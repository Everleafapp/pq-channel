//! Constants of the wire format. They match `suite.ts` in the TypeScript package.

/// The version byte of pairing messages and session frames, and the id of suite 1.
pub const VERSION: u8 = 1;
/// The name of suite 1. It is also the HKDF salt of the suite-1 combiner, so it must never change.
pub const SUITE: &str = "everleaf/pq-channel/v1 X25519+ML-KEM-768 HKDF-SHA256 XChaCha20-Poly1305";

/// X25519 public key length.
pub const X25519_PUBLIC: usize = 32;
/// X25519 secret key length.
pub const X25519_SECRET: usize = 32;
/// ML-KEM-768 encapsulation key length.
pub const MLKEM768_PUBLIC: usize = 1184;
/// ML-KEM-768 ciphertext length.
pub const MLKEM768_CIPHERTEXT: usize = 1088;
/// ML-KEM-768 key generation seed length (d || z).
pub const MLKEM768_SEED: usize = 64;

/// A hybrid public key: the X25519 key, then the ML-KEM-768 encapsulation key (suite 1). Suite 2 keys have the same
/// length with the parts in the other order.
pub const PUBLIC_KEY_LENGTH: usize = X25519_PUBLIC + MLKEM768_PUBLIC;
/// A secret key is one 32-byte seed; the component keys are derived from it.
pub const SECRET_KEY_LENGTH: usize = 32;
/// Suite-1 encapsulation: ephemeral X25519 public key, then the ML-KEM-768 ciphertext.
pub const ENC_LENGTH: usize = X25519_PUBLIC + MLKEM768_CIPHERTEXT;
/// Shared secret length.
pub const SHARED_SECRET_LENGTH: usize = 32;

/// Message kinds (second header byte).
pub mod kind {
    /// Sealed box.
    pub const SEAL: u8 = 0x01;
    /// Signed sealed box.
    pub const SIGNED_SEAL: u8 = 0x02;
    /// Payment note.
    pub const NOTE: u8 = 0x03;
    /// Card-details box.
    pub const CARD: u8 = 0x04;
    /// Pairing offer.
    pub const PAIR_OFFER: u8 = 0x10;
    /// Pairing answer.
    pub const PAIR_ANSWER: u8 = 0x11;
    /// Session frame.
    pub const FRAME: u8 = 0x20;
}
