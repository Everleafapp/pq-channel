//! XChaCha20-Poly1305 with the key and nonce derived by HKDF, so no nonce is ever chosen by hand.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::bytes::{concat, lp};
use crate::error::{Error, Result};

/// AEAD key length.
pub const KEY_LENGTH: usize = 32;
/// XChaCha20 nonce length.
pub const NONCE_LENGTH: usize = 24;
/// Poly1305 tag length.
pub const TAG_LENGTH: usize = 16;

/// Key (32) || nonce (24) for one message, from a fresh KEM shared secret.
pub(crate) fn derive_message_key(shared_secret: &[u8], purpose: &str, context: &[u8]) -> Zeroizing<[u8; KEY_LENGTH + NONCE_LENGTH]> {
    let hk = Hkdf::<Sha256>::from_prk(shared_secret).expect("shared secret is 32 bytes");
    let mut okm = Zeroizing::new([0u8; KEY_LENGTH + NONCE_LENGTH]);
    hk.expand(&concat(&[purpose.as_bytes(), &lp(context)]), okm.as_mut())
        .expect("56 bytes is a valid HKDF length");
    okm
}

pub(crate) fn encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    cipher
        .encrypt(nonce.try_into().expect("24-byte nonce"), Payload { msg: plaintext, aad })
        .expect("XChaCha20-Poly1305 accepts any message this crate builds")
}

pub(crate) fn decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() < TAG_LENGTH {
        return Err(Error::decrypt("ciphertext too short"));
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    cipher
        .decrypt(nonce.try_into().expect("24-byte nonce"), Payload { msg: ciphertext, aad })
        .map_err(|_| Error::decrypt_default())
}
