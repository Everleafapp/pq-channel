//! Length padding (ISO/IEC 7816-4: a 0x80 byte, then zeros up to the block size).

use crate::error::{Error, Result};

/// Pad `message` to a multiple of `block` bytes (1 to 65536). There is always at least one padding byte.
pub fn pad(message: &[u8], block: usize) -> Result<Vec<u8>> {
    if !(1..=65536).contains(&block) {
        return Err(Error::invalid("block must be 1..65536"));
    }
    let total = (message.len() + 1).div_ceil(block) * block;
    let mut out = vec![0u8; total];
    out[..message.len()].copy_from_slice(message);
    out[message.len()] = 0x80;
    Ok(out)
}

/// Remove padding added by [`pad`].
pub fn unpad(padded: &[u8]) -> Result<&[u8]> {
    let end = padded.iter().rposition(|&b| b != 0).ok_or_else(|| Error::invalid("bad padding"))?;
    if padded[end] != 0x80 {
        return Err(Error::invalid("bad padding"));
    }
    Ok(&padded[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_unpad() {
        assert_eq!(pad(b"abc", 4).unwrap(), b"abc\x80");
        assert_eq!(pad(b"abcd", 4).unwrap().len(), 8);
        assert_eq!(pad(b"", 1).unwrap(), b"\x80");
        assert_eq!(unpad(&pad(b"hello\0", 16).unwrap()).unwrap(), b"hello\0");
        assert!(pad(b"x", 0).is_err());
        assert!(pad(b"x", 65537).is_err());
        assert!(unpad(b"abc\0").is_err());
        assert!(unpad(b"").is_err());
    }
}
