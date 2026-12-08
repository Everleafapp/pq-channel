//! Byte and text helpers that must behave exactly like the TypeScript package's `bytes.ts`.

use crate::error::{Error, Result};

/// Concatenate byte slices.
pub(crate) fn concat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// Big-endian u32 length prefix, then the bytes.
///
/// # Panics
/// If `b` is longer than `u32::MAX` bytes (the TypeScript package cannot encode that either).
pub(crate) fn lp(b: &[u8]) -> Vec<u8> {
    let n = u32::try_from(b.len()).expect("field longer than 2^32 - 1 bytes");
    let mut out = Vec::with_capacity(4 + b.len());
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(b);
    out
}

/// Constant-time equality for equal-length inputs; `false` if the lengths differ.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    // Keep the optimiser from turning the loop into an early exit.
    core::hint::black_box(d) == 0
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding (RFC 4648 section 5).
pub fn to_base64url(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    let mut chunks = b.chunks_exact(3);
    for c in &mut chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        for shift in [18, 12, 6, 0] {
            out.push(B64URL[((n >> shift) & 63) as usize] as char);
        }
    }
    match chunks.remainder() {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(B64URL[((n >> 18) & 63) as usize] as char);
            out.push(B64URL[((n >> 12) & 63) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            for shift in [18, 12, 6] {
                out.push(B64URL[((n >> shift) & 63) as usize] as char);
            }
        }
        _ => {}
    }
    out
}

/// Decode unpadded base64url. Rejects other characters, impossible lengths and non-zero trailing bits, so one
/// value has exactly one encoding.
pub fn from_base64url(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(Error::invalid("invalid base64url"));
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in bytes {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(Error::invalid("invalid base64url")),
        };
        acc = ((acc << 6) | u32::from(v)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && acc & ((1 << bits) - 1) != 0 {
        return Err(Error::invalid("invalid base64url (trailing bits)"));
    }
    Ok(out)
}

/// Lower-case hex.
pub fn to_hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Hex to bytes; an optional `0x` prefix and either case are accepted.
pub fn from_hex(hex: &str) -> Result<Vec<u8>> {
    let h = hex.strip_prefix("0x").unwrap_or(hex).as_bytes();
    if !h.len().is_multiple_of(2) {
        return Err(Error::invalid("invalid hex"));
    }
    let nib = |c: u8| -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(Error::invalid("invalid hex")),
        }
    };
    h.chunks_exact(2).map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?)).collect()
}

/// The characters JavaScript's `String.prototype.trim` and the regex class `\s` treat as white space
/// (ECMA-262 WhiteSpace and LineTerminator). This is not the same set as Rust's `char::is_whitespace`:
/// JavaScript includes U+FEFF and excludes U+0085.
pub(crate) fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}'
    )
}

/// JavaScript's `String.prototype.trim`.
pub(crate) fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_space)
}

/// The length of a string in UTF-16 code units (JavaScript's `string.length`).
pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Strict UTF-8 decoding. Like the TypeScript package (`TextDecoder` with `fatal: true, ignoreBOM: true`), a
/// leading U+FEFF is kept as part of the text.
pub(crate) fn from_utf8(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|_| Error::invalid("invalid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_round_trip_and_canonical() {
        for n in 0..40 {
            let b: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(from_base64url(&to_base64url(&b)).unwrap(), b);
        }
        assert!(from_base64url("A").is_err());
        assert!(from_base64url("AB").is_err(), "non-zero trailing bits");
        assert_eq!(from_base64url("AA").unwrap(), vec![0]);
        assert!(from_base64url("AA==").is_err(), "no padding characters");
        assert!(from_base64url("A+").is_err(), "standard alphabet is refused");
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(from_hex("0x00ffA0").unwrap(), vec![0, 255, 160]);
        assert_eq!(to_hex(&[0, 255, 160]), "00ffa0");
        assert!(from_hex("0").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn js_whitespace_set() {
        assert!(is_js_space('\u{FEFF}'));
        assert!(!is_js_space('\u{85}'));
        assert_eq!(js_trim("\u{FEFF} x \n"), "x");
        assert_eq!(js_trim("\u{85}x"), "\u{85}x");
    }
}
