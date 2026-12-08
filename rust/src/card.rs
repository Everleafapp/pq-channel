//! Card details sealed to a device key, compatible with `card.ts`.
//!
//! The body is JSON `{"v":1,"pan":...,"cvv":...,"expMonth":...,"expYear":...,"name"?:...,"notAfter":...}`, padded
//! to 128 bytes, sealed with kind 0x04 and context `card:<cardId>`.

use serde_json::Value;

use crate::bytes::{from_utf8, utf16_len};
use crate::error::{Error, Result};
use crate::seal::{open_inner, seal_inner, SealOptions};
use crate::suite::kind;

const PAD: usize = 128;

/// Card details.
#[derive(Clone, PartialEq, Eq)]
pub struct CardDetails {
    /// Primary account number, 12 to 19 digits.
    pub pan: String,
    /// 3 or 4 digits.
    pub cvv: String,
    /// 1 to 12.
    pub exp_month: u32,
    /// Four-digit year (2000 to 2099).
    pub exp_year: u32,
    /// Name on the card, at most 64 bytes.
    pub name: Option<String>,
}

impl core::fmt::Debug for CardDetails {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CardDetails { .. }")
    }
}

/// Overwrite the number, CVV and name in memory (wrap a card in `zeroize::Zeroizing` to do it on drop).
impl zeroize::Zeroize for CardDetails {
    fn zeroize(&mut self) {
        self.pan.zeroize();
        self.cvv.zeroize();
        self.name.zeroize();
    }
}

fn all_digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// The Luhn check digit test.
pub fn luhn_valid(pan: &str) -> bool {
    if !all_digits(pan, 12, 19) {
        return false;
    }
    let mut sum = 0u32;
    for (i, b) in pan.bytes().rev().enumerate() {
        let mut d = u32::from(b - b'0');
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

/// Check a card's fields.
pub fn validate_card(c: &CardDetails) -> Result<()> {
    if !luhn_valid(&c.pan) {
        return Err(Error::invalid("card number fails the Luhn check"));
    }
    if !all_digits(&c.cvv, 3, 4) {
        return Err(Error::invalid("cvv must be 3 or 4 digits"));
    }
    if !(1..=12).contains(&c.exp_month) {
        return Err(Error::invalid("expMonth must be 1..12"));
    }
    if !(2000..=2099).contains(&c.exp_year) {
        return Err(Error::invalid("expYear must be a four-digit year"));
    }
    if c.name.as_ref().is_some_and(|n| n.len() > 64) {
        return Err(Error::invalid("name must be at most 64 bytes"));
    }
    Ok(())
}

fn context(card_id: &str) -> Result<String> {
    let n = utf16_len(card_id);
    if n == 0 || n > 128 {
        return Err(Error::invalid("cardId must be 1..128 characters"));
    }
    Ok(format!("card:{card_id}"))
}

fn now_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Options for [`seal_card_details`] and [`open_card_details`].
#[derive(Clone, Debug, Default)]
pub struct CardOptions<'a> {
    /// The card's id in your system. The same id must be given to open.
    pub card_id: &'a str,
    /// seal: unix seconds after which the box must not be opened. Default now + 600.
    pub not_after: Option<u64>,
    /// The current time in unix seconds (tests). Default: the system clock.
    pub now: Option<u64>,
}

fn body(card: &CardDetails, not_after: u64) -> Vec<u8> {
    // The same key order and escaping as the TypeScript package's JSON.stringify, so both give the same bytes.
    let q = |s: &str| serde_json::to_string(s).expect("a string always serialises");
    let mut out = format!(
        "{{\"v\":1,\"pan\":{},\"cvv\":{},\"expMonth\":{},\"expYear\":{}",
        q(&card.pan),
        q(&card.cvv),
        card.exp_month,
        card.exp_year
    );
    if let Some(n) = card.name.as_ref().filter(|n| !n.is_empty()) {
        out.push_str(&format!(",\"name\":{}", q(n)));
    }
    out.push_str(&format!(",\"notAfter\":{not_after}}}"));
    out.into_bytes()
}

/// Seal card details to a device public key.
pub fn seal_card_details(device_public_key: &[u8], card: &CardDetails, o: &CardOptions<'_>) -> Result<Vec<u8>> {
    seal_card_inner(device_public_key, card, o, None)
}

pub(crate) fn seal_card_inner(
    device_public_key: &[u8],
    card: &CardDetails,
    o: &CardOptions<'_>,
    randomness: Option<&[u8; 64]>,
) -> Result<Vec<u8>> {
    validate_card(card)?;
    let not_after = o.not_after.unwrap_or_else(|| o.now.unwrap_or_else(now_sec) + 600);
    let ctx = context(o.card_id)?;
    let plain = zeroize::Zeroizing::new(body(card, not_after));
    let so = SealOptions {
        context: ctx.as_bytes(),
        pad_block: PAD,
        ..SealOptions::default()
    };
    seal_inner(device_public_key, &plain, &so, kind::CARD, randomness)
}

/// Open a card-details box. Fails if it isn't for this device and card, or has expired.
///
/// This is stricter than the TypeScript package about the JSON types inside the box (strings must be strings,
/// numbers numbers). Boxes made by either package always pass.
pub fn open_card_details(device_secret_key: &[u8], sealed: &[u8], o: &CardOptions<'_>) -> Result<CardDetails> {
    let ctx = context(o.card_id)?;
    let so = SealOptions {
        context: ctx.as_bytes(),
        pad_block: PAD,
        ..SealOptions::default()
    };
    let pt = zeroize::Zeroizing::new(open_inner(device_secret_key, sealed, &so, kind::CARD)?);
    let bad = || Error::decrypt("card box content is not valid");
    let text = zeroize::Zeroizing::new(from_utf8(&pt).map_err(|_| bad())?);
    let j: Value = serde_json::from_str(&text).map_err(|_| bad())?;
    let obj = j.as_object().ok_or_else(bad)?;
    if obj.get("v").and_then(Value::as_f64) != Some(1.0) {
        return Err(bad());
    }
    let not_after = obj.get("notAfter").and_then(Value::as_f64).ok_or_else(bad)?;
    if (o.now.unwrap_or_else(now_sec) as f64) > not_after {
        return Err(Error::decrypt("card box has expired; ask for a new one"));
    }
    let s = |k: &str| obj.get(k).and_then(Value::as_str).map(str::to_string).ok_or_else(bad);
    let int = |k: &str| {
        obj.get(k)
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(bad)
    };
    let name = match obj.get("name") {
        None | Some(Value::Null) => None,
        Some(Value::String(n)) if n.is_empty() => None,
        Some(Value::String(n)) => Some(n.clone()),
        Some(_) => return Err(bad()),
    };
    let card = CardDetails {
        pan: s("pan")?,
        cvv: s("cvv")?,
        exp_month: int("expMonth")?,
        exp_year: int("expYear")?,
        name,
    };
    validate_card(&card).map_err(|e| Error::invalid(e.message()))?;
    Ok(card)
}
