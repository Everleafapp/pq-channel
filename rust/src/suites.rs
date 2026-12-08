//! Cipher suites and negotiation. The first header byte of a sealed box names its suite.
//!
//! Suite 1 is the v1 hybrid KEM (stable, the default). Suite 2 is X-Wing (experimental, opt-in on both sides).

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kem::{self, Encapsulation, KeyPair};
use crate::xwing;

/// A cipher suite id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SuiteId {
    /// Suite 1: X25519 + ML-KEM-768 with the HKDF-SHA256 combiner.
    V1Hybrid = 1,
    /// Suite 2: X-Wing (draft-connolly-cfrg-xwing-kem-10).
    XWing = 2,
}

/// Whether a suite may be used by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteStatus {
    /// May be used by default.
    Stable,
    /// Only when both sides opt in.
    Experimental,
}

/// What this crate offers by default, most preferred first.
pub const DEFAULT_SUITES: &[SuiteId] = &[SuiteId::V1Hybrid];

impl SuiteId {
    /// The suite with this id byte, if it is known.
    pub fn from_byte(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::V1Hybrid),
            2 => Some(Self::XWing),
            _ => None,
        }
    }

    /// The id byte.
    pub fn byte(self) -> u8 {
        self as u8
    }

    /// The suite's full name.
    pub fn name(self) -> &'static str {
        match self {
            Self::V1Hybrid => crate::suite::SUITE,
            Self::XWing => "everleaf/pq-channel/v2 X-Wing (draft-connolly-cfrg-xwing-kem-10) XChaCha20-Poly1305",
        }
    }

    /// Stable or experimental.
    pub fn status(self) -> SuiteStatus {
        match self {
            Self::V1Hybrid => SuiteStatus::Stable,
            Self::XWing => SuiteStatus::Experimental,
        }
    }

    /// Public key length (1216 for both suites).
    pub fn public_key_length(self) -> usize {
        1216
    }

    /// Secret key length (a 32-byte seed for both suites).
    pub fn secret_key_length(self) -> usize {
        32
    }

    /// Encapsulation length (1120 for both suites).
    pub fn enc_length(self) -> usize {
        1120
    }

    /// A key pair for this suite. Keys are per suite: one seed gives different public keys under each suite.
    pub fn generate_key_pair(self, seed: Option<&[u8]>) -> Result<KeyPair> {
        match self {
            Self::V1Hybrid => kem::generate_key_pair(seed),
            Self::XWing => xwing::generate_key_pair(seed),
        }
    }

    /// Encapsulate to a public key of this suite.
    pub fn encapsulate(self, public_key: &[u8]) -> Result<Encapsulation> {
        match self {
            Self::V1Hybrid => kem::encapsulate(public_key),
            Self::XWing => xwing::encapsulate(public_key),
        }
    }

    /// Encapsulate with fixed randomness (test vectors only). Suite 1: X25519 secret || ML-KEM message. Suite 2:
    /// ML-KEM message || X25519 secret.
    pub fn encapsulate_derand(self, public_key: &[u8], randomness: &[u8; 64]) -> Result<Encapsulation> {
        match self {
            Self::V1Hybrid => kem::encapsulate_derand(public_key, randomness),
            Self::XWing => xwing::encapsulate_derand(public_key, randomness),
        }
    }

    /// Decapsulate.
    pub fn decapsulate(self, secret_key: &[u8], enc: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        match self {
            Self::V1Hybrid => kem::decapsulate(secret_key, enc),
            Self::XWing => xwing::decapsulate(secret_key, enc),
        }
    }
}

/// The suite to use: the first of OUR preferences that the peer also supports. Unknown ids on their side are
/// ignored; unknown ids on our side are an error.
pub fn negotiate(ours: &[u8], theirs: &[u8]) -> Result<SuiteId> {
    let mut parsed = Vec::with_capacity(ours.len());
    for &id in ours {
        parsed.push(SuiteId::from_byte(id).ok_or_else(|| Error::invalid(format!("unknown cipher suite {id}")))?);
    }
    for (i, &id) in ours.iter().enumerate() {
        if theirs.contains(&id) {
            return Ok(parsed[i]);
        }
    }
    let list = |l: &[u8]| {
        if l.is_empty() {
            "none".to_string()
        } else {
            l.iter().map(u8::to_string).collect::<Vec<_>>().join(",")
        }
    };
    Err(Error::invalid(format!(
        "no common cipher suite (ours: {}; theirs: {})",
        list(ours),
        list(theirs)
    )))
}

/// A suite list on the wire: count (1 byte), then one byte per id. 1 to 32 distinct non-zero ids.
pub fn encode_suite_list(ids: &[u8]) -> Result<Vec<u8>> {
    if ids.is_empty() || ids.len() > 32 {
        return Err(Error::invalid("a suite list has 1 to 32 entries"));
    }
    if let Some(bad) = ids.iter().find(|&&id| id == 0) {
        return Err(Error::invalid(format!("bad suite id {bad}")));
    }
    if has_duplicates(ids) {
        return Err(Error::invalid("duplicate suite id"));
    }
    let mut out = Vec::with_capacity(1 + ids.len());
    out.push(ids.len() as u8);
    out.extend_from_slice(ids);
    Ok(out)
}

/// Parse a suite list. Like the TypeScript package, this checks the count byte and duplicates only.
pub fn decode_suite_list(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() < 2 || bytes[0] == 0 || bytes.len() != 1 + bytes[0] as usize {
        return Err(Error::invalid("bad suite list"));
    }
    let ids = bytes[1..].to_vec();
    if has_duplicates(&ids) {
        return Err(Error::invalid("duplicate suite id"));
    }
    Ok(ids)
}

fn has_duplicates(ids: &[u8]) -> bool {
    let mut seen = [false; 256];
    ids.iter().any(|&id| core::mem::replace(&mut seen[id as usize], true))
}

/// Anti-downgrade binding: a hash of both offered lists and the choice.
pub fn negotiation_transcript(initiator: &[u8], responder: &[u8], chosen: u8) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"everleaf/pq-channel suite negotiation");
    h.update(encode_suite_list(initiator)?);
    h.update(encode_suite_list(responder)?);
    h.update([chosen]);
    Ok(h.finalize().into())
}
