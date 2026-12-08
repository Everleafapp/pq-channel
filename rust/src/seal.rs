//! Sealed boxes: encrypt to a public key with no prior contact and no sender key.
//!
//! ```text
//! box = suite(1) || kind(1) || enc(1120) || ciphertext(n + 16)
//! key || nonce = HKDF-Expand(ss, "seal" || lp(header || lp(context)), 56)
//! aad          = header || lp(aad)
//! ```

use crate::aead::{decrypt, derive_message_key, encrypt};
use crate::bytes::{concat, lp};
use crate::error::{Error, Result};
use crate::pad::{pad, unpad};
use crate::suite::{kind, ENC_LENGTH};
use crate::suites::SuiteId;

const HEADER_LENGTH: usize = 2;
/// Bytes a sealed box adds to the (padded) plaintext.
pub const SEAL_OVERHEAD: usize = HEADER_LENGTH + ENC_LENGTH + 16;

/// Options for [`seal`] and [`open`]. The defaults match the TypeScript package.
#[derive(Clone, Debug)]
pub struct SealOptions<'a> {
    /// What the box is for (for example `card:4f1c`). Must match on open. Default empty.
    pub context: &'a [u8],
    /// Extra authenticated data that travels outside the box. Must be supplied again on open. Default empty.
    pub aad: &'a [u8],
    /// Pad the plaintext to a multiple of this many bytes (1 to 65536); 0 means no padding. Default 0.
    pub pad_block: usize,
    /// seal: the suite to use. Default suite 1.
    pub suite: SuiteId,
    /// open: the suites accepted. Default suite 1 only.
    pub accept: &'a [SuiteId],
}

impl Default for SealOptions<'_> {
    fn default() -> Self {
        Self {
            context: &[],
            aad: &[],
            pad_block: 0,
            suite: SuiteId::V1Hybrid,
            accept: &[SuiteId::V1Hybrid],
        }
    }
}

impl<'a> SealOptions<'a> {
    /// Options with a context string and everything else default.
    pub fn with_context(context: &'a str) -> Self {
        Self {
            context: context.as_bytes(),
            ..Self::default()
        }
    }
}

fn message_key_context(header: &[u8], context: &[u8]) -> Vec<u8> {
    concat(&[header, &lp(context)])
}

/// Seal `plaintext` to `recipient_public_key`.
pub fn seal(recipient_public_key: &[u8], plaintext: &[u8], o: &SealOptions<'_>) -> Result<Vec<u8>> {
    seal_inner(recipient_public_key, plaintext, o, kind::SEAL, None)
}

pub(crate) fn seal_inner(
    recipient_public_key: &[u8],
    plaintext: &[u8],
    o: &SealOptions<'_>,
    kind: u8,
    randomness: Option<&[u8; 64]>,
) -> Result<Vec<u8>> {
    let header = [o.suite.byte(), kind];
    let e = match randomness {
        Some(r) => o.suite.encapsulate_derand(recipient_public_key, r)?,
        None => o.suite.encapsulate(recipient_public_key)?,
    };
    let km = derive_message_key(e.shared_secret.as_ref(), "seal", &message_key_context(&header, o.context));
    let padded;
    let body = if o.pad_block != 0 {
        padded = zeroize::Zeroizing::new(pad(plaintext, o.pad_block)?);
        padded.as_slice()
    } else {
        plaintext
    };
    let ct = encrypt(&km[..32], &km[32..], body, &concat(&[&header, &lp(o.aad)]));
    Ok(concat(&[&header, &e.enc, &ct]))
}

/// The kind byte of a box, without opening it.
pub fn kind_of(sealed: &[u8]) -> Result<u8> {
    if sealed.len() < HEADER_LENGTH || SuiteId::from_byte(sealed[0]).is_none() {
        return Err(Error::decrypt("not a pq-channel message"));
    }
    Ok(sealed[1])
}

/// The cipher suite of a box, without opening it.
pub fn suite_of(sealed: &[u8]) -> Result<SuiteId> {
    kind_of(sealed)?;
    Ok(SuiteId::from_byte(sealed[0]).expect("checked by kind_of"))
}

/// Open a sealed box.
pub fn open(recipient_secret_key: &[u8], sealed: &[u8], o: &SealOptions<'_>) -> Result<Vec<u8>> {
    open_inner(recipient_secret_key, sealed, o, kind::SEAL)
}

pub(crate) fn open_inner(recipient_secret_key: &[u8], sealed: &[u8], o: &SealOptions<'_>, expected_kind: u8) -> Result<Vec<u8>> {
    if sealed.len() < HEADER_LENGTH {
        return Err(Error::decrypt("box too short"));
    }
    let suite = suite_of(sealed)?;
    if !o.accept.contains(&suite) {
        return Err(Error::decrypt(format!("cipher suite {} not accepted", suite.byte())));
    }
    let enc_len = suite.enc_length();
    if sealed.len() < HEADER_LENGTH + enc_len + 16 {
        return Err(Error::decrypt("box too short"));
    }
    if sealed[1] != expected_kind {
        return Err(Error::decrypt(format!(
            "wrong message kind (expected {expected_kind}, got {})",
            sealed[1]
        )));
    }
    let header = &sealed[..HEADER_LENGTH];
    let enc = &sealed[HEADER_LENGTH..HEADER_LENGTH + enc_len];
    let ss = suite.decapsulate(recipient_secret_key, enc).map_err(|_| Error::decrypt_default())?;
    let km = derive_message_key(ss.as_ref(), "seal", &message_key_context(header, o.context));
    let pt = decrypt(
        &km[..32],
        &km[32..],
        &sealed[HEADER_LENGTH + enc_len..],
        &concat(&[header, &lp(o.aad)]),
    )?;
    if o.pad_block == 0 {
        return Ok(pt);
    }
    let pt = zeroize::Zeroizing::new(pt);
    unpad(&pt).map(<[u8]>::to_vec).map_err(|_| Error::decrypt("bad padding"))
}
