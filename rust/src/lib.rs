//! # pq-channel
//!
//! Hybrid post-quantum encryption for wallet data flows, byte-compatible with the `pq-channel` TypeScript package:
//! the same keys, boxes, notes, card boxes, pairing messages and session frames.
//!
//! - Suite 1 (default): X25519 + ML-KEM-768 with an HKDF-SHA256 combiner.
//! - Suite 2 (opt-in on both sides): X-Wing (draft-connolly-cfrg-xwing-kem-10).
//! - Payloads: XChaCha20-Poly1305. Optional sender signatures: ML-DSA-65.
//!
//! The shared secret stays secret while either X25519 or ML-KEM-768 holds.
//!
//! ```
//! use pq_channel::{generate_key_pair, open, seal, SealOptions};
//!
//! let me = generate_key_pair(None).unwrap();
//! let o = SealOptions::with_context("memo:1");
//! let sealed = seal(&me.public_key, b"hello", &o).unwrap();
//! assert_eq!(open(me.secret_key.as_ref(), &sealed, &o).unwrap(), b"hello");
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod aead;
pub mod armor;
mod bytes;
pub mod card;
mod error;
pub mod kem;
pub mod notes;
pub mod pad;
pub mod pairing;
mod random;
pub mod seal;
pub mod session;
pub mod sign;
pub mod suite;
pub mod suites;
pub mod xwing;

pub use armor::{armor, dearmor, ArmorLabel};
pub use bytes::{from_base64url, from_hex, to_base64url, to_hex};
pub use card::{open_card_details, seal_card_details, CardDetails, CardOptions};
pub use error::{Error, ErrorKind, Result};
pub use kem::{decapsulate, encapsulate, fingerprint, generate_key_pair, public_key_of, Encapsulation, KeyPair};
pub use notes::{open_note, seal_note, NoteSender, PaymentNote};
pub use pairing::{accept_answer, answer_offer, create_offer, decode_offer, PairingResult, PendingOffer};
pub use seal::{kind_of, open, seal, suite_of, SealOptions, SEAL_OVERHEAD};
pub use session::Session;
pub use sign::{generate_signing_key_pair, open_signed, seal_signed, sign, verify, SigningKeyPair};
pub use suites::{negotiate, SuiteId, DEFAULT_SUITES};

/// Functions that take fixed randomness, for test vectors and cross-language checks only. Never use them with
/// anything but fresh uniform random bytes in real use.
#[doc(hidden)]
pub mod hazmat {
    use crate::card::{seal_card_inner, CardDetails, CardOptions};
    use crate::error::Result;
    use crate::notes::{seal_note_derand, PaymentNote};
    use crate::seal::{open_inner, seal_inner, SealOptions};

    /// Seal with fixed KEM randomness and an explicit kind byte.
    pub fn seal_derand(
        recipient_public_key: &[u8],
        plaintext: &[u8],
        o: &SealOptions<'_>,
        kind: u8,
        randomness: &[u8; 64],
    ) -> Result<Vec<u8>> {
        seal_inner(recipient_public_key, plaintext, o, kind, Some(randomness))
    }

    /// Open a box of any kind byte.
    pub fn open_kind(recipient_secret_key: &[u8], sealed: &[u8], o: &SealOptions<'_>, kind: u8) -> Result<Vec<u8>> {
        open_inner(recipient_secret_key, sealed, o, kind)
    }

    /// Seal card details with fixed randomness.
    pub fn seal_card_derand(device_public_key: &[u8], card: &CardDetails, o: &CardOptions<'_>, randomness: &[u8; 64]) -> Result<Vec<u8>> {
        seal_card_inner(device_public_key, card, o, Some(randomness))
    }

    /// Seal a note with fixed randomness; `sign_with` is (seed, ML-DSA rnd).
    pub fn seal_note_derand_with(
        recipient_public_key: &[u8],
        note: &PaymentNote,
        binding: &str,
        sign_with: Option<(&[u8; 32], &[u8; 32])>,
        randomness: &[u8; 64],
    ) -> Result<Vec<u8>> {
        seal_note_derand(recipient_public_key, note, binding, sign_with, randomness)
    }
}
