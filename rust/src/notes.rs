//! Encrypted payment notes, compatible with `notes.ts`.
//!
//! The body is JSON `{"v":1,"memo"?:...,"invoice"?:...,"amount"?:...,"asset"?:...}`, at most 2048 bytes, padded to
//! 64 bytes, sealed with kind 0x03 (or signed with kind 0x02) and context `note:<binding>`.

use serde_json::Value;

use crate::bytes::{from_utf8, is_js_space, utf16_len};
use crate::error::{Error, Result};
use crate::seal::{open_inner, seal_inner, SealOptions};
use crate::sign::{open_signed, seal_signed, seal_signed_derand};
use crate::suite::kind;

const PAD: usize = 64;
const MAX: usize = 2048;

/// A payment note. Every field is optional.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentNote {
    /// Free text.
    pub memo: Option<String>,
    /// An `https://` link, for example an invoice.
    pub invoice: Option<String>,
    /// A decimal amount, for display only.
    pub amount: Option<String>,
    /// A short ticker.
    pub asset: Option<String>,
}

fn check(n: &PaymentNote) -> Result<()> {
    if let Some(i) = &n.invoice {
        let ok = i
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.chars().any(is_js_space));
        if !ok {
            return Err(Error::invalid("invoice must be an https:// link"));
        }
    }
    if let Some(a) = &n.amount {
        let mut parts = a.splitn(2, '.');
        let whole = parts.next().unwrap_or("");
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if !digits(whole) || parts.next().is_some_and(|f| !digits(f)) {
            return Err(Error::invalid("amount must be a decimal string"));
        }
    }
    if let Some(t) = &n.asset {
        if !(1..=16).contains(&t.len()) || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'$' || b == b'-') {
            return Err(Error::invalid("asset must be a short ticker"));
        }
    }
    Ok(())
}

fn encode(n: &PaymentNote) -> Result<Vec<u8>> {
    check(n)?;
    // Keys in this order, escaped as JSON.stringify does. The TypeScript package keeps the caller's key order, so
    // its bytes match these when the caller lists the fields in this order.
    let mut out = String::from("{\"v\":1");
    for (k, v) in [
        ("memo", &n.memo),
        ("invoice", &n.invoice),
        ("amount", &n.amount),
        ("asset", &n.asset),
    ] {
        if let Some(v) = v {
            out.push_str(&format!(
                ",\"{k}\":{}",
                serde_json::to_string(v).expect("a string always serialises")
            ));
        }
    }
    out.push('}');
    if out.len() > MAX {
        return Err(Error::invalid(format!("note is longer than {MAX} bytes")));
    }
    Ok(out.into_bytes())
}

fn decode(b: &[u8]) -> Result<PaymentNote> {
    let bad = || Error::decrypt("note content is not valid");
    let text = from_utf8(b).map_err(|_| bad())?;
    let j: Value = serde_json::from_str(&text).map_err(|_| bad())?;
    let obj = j.as_object().ok_or_else(bad)?;
    if obj.get("v").and_then(Value::as_f64) != Some(1.0) {
        return Err(bad());
    }
    let mut n = PaymentNote::default();
    for (k, v) in obj {
        let slot = match k.as_str() {
            "v" => continue,
            "memo" => &mut n.memo,
            "invoice" => &mut n.invoice,
            "amount" => &mut n.amount,
            "asset" => &mut n.asset,
            _ => return Err(bad()),
        };
        *slot = Some(v.as_str().ok_or_else(bad)?.to_string());
    }
    check(&n).map_err(|_| bad())?;
    Ok(n)
}

fn context(binding: &str) -> Result<String> {
    let len = utf16_len(binding);
    if len == 0 || len > 256 {
        return Err(Error::invalid("binding must be 1..256 characters"));
    }
    Ok(format!("note:{binding}"))
}

/// Seal a note to the receiver. With `sign_with` (a 32-byte ML-DSA-65 seed) the note is also signed.
pub fn seal_note(recipient_public_key: &[u8], note: &PaymentNote, binding: &str, sign_with: Option<&[u8; 32]>) -> Result<Vec<u8>> {
    let body = encode(note)?;
    let ctx = context(binding)?;
    let so = SealOptions {
        context: ctx.as_bytes(),
        pad_block: PAD,
        ..SealOptions::default()
    };
    match sign_with {
        Some(seed) => seal_signed(recipient_public_key, &body, seed, &so),
        None => seal_inner(recipient_public_key, &body, &so, kind::NOTE, None),
    }
}

pub(crate) fn seal_note_derand(
    recipient_public_key: &[u8],
    note: &PaymentNote,
    binding: &str,
    sign_with: Option<(&[u8; 32], &[u8; 32])>,
    randomness: &[u8; 64],
) -> Result<Vec<u8>> {
    let body = encode(note)?;
    let ctx = context(binding)?;
    let so = SealOptions {
        context: ctx.as_bytes(),
        pad_block: PAD,
        ..SealOptions::default()
    };
    match sign_with {
        Some((seed, rnd)) => seal_signed_derand(recipient_public_key, &body, seed, &so, rnd, randomness),
        None => seal_inner(recipient_public_key, &body, &so, kind::NOTE, Some(randomness)),
    }
}

/// Who must have signed a note, for [`open_note`].
#[derive(Clone, Copy, Debug)]
pub struct NoteSender<'a> {
    /// The sender's ML-DSA-65 public key.
    pub sender_public_key: &'a [u8],
    /// The receiver's own hybrid public key (bound into the signature).
    pub recipient_public_key: &'a [u8],
}

/// Open a note. With `from`, the note must be signed by that sender.
///
/// Stricter than the TypeScript package about JSON types (every field must be a string).
pub fn open_note(recipient_secret_key: &[u8], sealed: &[u8], binding: &str, from: Option<NoteSender<'_>>) -> Result<PaymentNote> {
    let ctx = context(binding)?;
    let so = SealOptions {
        context: ctx.as_bytes(),
        pad_block: PAD,
        ..SealOptions::default()
    };
    let body = match from {
        Some(f) => open_signed(recipient_secret_key, f.recipient_public_key, sealed, f.sender_public_key, &so)?,
        None => open_inner(recipient_secret_key, sealed, &so, kind::NOTE)?,
    };
    decode(&body)
}
