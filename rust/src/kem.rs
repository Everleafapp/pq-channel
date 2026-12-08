//! Suite 1: X25519 + ML-KEM-768, combined with HKDF-SHA256. Byte-compatible with `kem.ts`.
//!
//! ```text
//! ikm        = ss_mlkem || ss_x25519
//! prk        = HKDF-Extract(salt = SUITE, ikm)
//! transcript = SHA-256("hybrid-kem" || eph_x25519_pub || mlkem_ct || recipient_pub)
//! ss         = HKDF-Expand(prk, info = "hybrid-kem" || transcript, 32)
//! ```
//!
//! The secret key is a 32-byte seed. Both component keys come from
//! `HKDF-SHA256(ikm = seed, salt = SUITE || " keygen", info = "x25519 || ml-kem-768 seed", 96)`:
//! the first 32 bytes are the X25519 secret, the next 64 the ML-KEM-768 seed (d || z).

use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport};
use sha2::{Digest, Sha256};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::{concat, ct_eq};
use crate::error::{Error, Result};
use crate::random::random_array;
use crate::suite::{ENC_LENGTH, MLKEM768_CIPHERTEXT, PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, SHARED_SECRET_LENGTH, SUITE, X25519_PUBLIC};

const LABEL: &[u8] = b"hybrid-kem";

/// A key pair. The secret key is the 32-byte seed; keep it secret.
#[derive(Clone)]
pub struct KeyPair {
    /// The public key (1216 bytes).
    pub public_key: Vec<u8>,
    /// The 32-byte seed. It is wiped when the key pair is dropped.
    pub secret_key: Zeroizing<[u8; SECRET_KEY_LENGTH]>,
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

/// The result of encapsulating to a public key.
pub struct Encapsulation {
    /// Send this to the key owner.
    pub enc: Vec<u8>,
    /// The 32-byte shared secret. Never send it.
    pub shared_secret: Zeroizing<[u8; SHARED_SECRET_LENGTH]>,
}

pub(crate) fn seed_array(seed: &[u8]) -> Result<[u8; SECRET_KEY_LENGTH]> {
    seed.try_into()
        .map_err(|_| Error::invalid(format!("secret key must be {SECRET_KEY_LENGTH} bytes")))
}

struct Expanded {
    x_secret: Zeroizing<[u8; 32]>,
    x_public: [u8; 32],
    kem: DecapsulationKey,
}

fn expand_seed(seed: &[u8; SECRET_KEY_LENGTH]) -> Expanded {
    let salt = concat(&[SUITE.as_bytes(), b" keygen"]);
    let hk = Hkdf::<Sha256>::new(Some(&salt), seed);
    let mut okm = Zeroizing::new([0u8; 96]);
    hk.expand(b"x25519 || ml-kem-768 seed", okm.as_mut())
        .expect("96 bytes is a valid HKDF length");
    let mut x_secret = Zeroizing::new([0u8; 32]);
    x_secret.copy_from_slice(&okm[..32]);
    let mut kem_seed: Array<u8, _> = Array::default();
    kem_seed.copy_from_slice(&okm[32..96]);
    let kem = DecapsulationKey::from_seed(kem_seed);
    kem_seed.zeroize();
    let x_public = x25519(*x_secret, X25519_BASEPOINT_BYTES);
    Expanded { x_secret, x_public, kem }
}

fn public_key_from(e: &Expanded) -> Vec<u8> {
    let ek = e.kem.encapsulation_key().to_bytes();
    concat(&[&e.x_public, ek.as_slice()])
}

/// A new key pair. Pass a 32-byte seed for a deterministic one (tests, or a seed you already store safely).
pub fn generate_key_pair(seed: Option<&[u8]>) -> Result<KeyPair> {
    let secret_key = Zeroizing::new(match seed {
        Some(s) => seed_array(s)?,
        None => random_array()?,
    });
    let public_key = public_key_from(&expand_seed(&secret_key));
    Ok(KeyPair { public_key, secret_key })
}

/// The public key that belongs to a secret key.
pub fn public_key_of(secret_key: &[u8]) -> Result<Vec<u8>> {
    Ok(generate_key_pair(Some(secret_key))?.public_key)
}

/// Split a suite-1 public key into its X25519 part and its ML-KEM-768 part.
pub fn split_public_key(public_key: &[u8]) -> Result<(&[u8], &[u8])> {
    if public_key.len() != PUBLIC_KEY_LENGTH {
        return Err(Error::invalid(format!("public key must be {PUBLIC_KEY_LENGTH} bytes")));
    }
    Ok(public_key.split_at(X25519_PUBLIC))
}

/// X25519 with the RFC 7748 section 6.1 all-zero check (a low-order point gives no shared secret).
pub(crate) fn x25519_shared(secret: &[u8; 32], public: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let p: [u8; 32] = public.try_into().map_err(|_| Error::invalid("invalid X25519 public key"))?;
    let ss = Zeroizing::new(x25519(*secret, p));
    if ct_eq(ss.as_ref(), &[0u8; 32]) {
        return Err(Error::invalid("invalid X25519 public key (low order)"));
    }
    Ok(ss)
}

pub(crate) fn mlkem_encapsulation_key(bytes: &[u8]) -> Result<EncapsulationKey> {
    let arr = Array::try_from(bytes).map_err(|_| Error::invalid("invalid ML-KEM-768 public key"))?;
    EncapsulationKey::new(&arr).map_err(|_| Error::invalid("invalid ML-KEM-768 public key"))
}

/// The suite-1 combiner.
pub fn combine(ss_mlkem: &[u8], ss_x25519: &[u8], enc: &[u8], recipient_public_key: &[u8]) -> Zeroizing<[u8; SHARED_SECRET_LENGTH]> {
    let ikm = Zeroizing::new(concat(&[ss_mlkem, ss_x25519]));
    let hk = Hkdf::<Sha256>::new(Some(SUITE.as_bytes()), &ikm);
    let transcript = Sha256::digest(concat(&[LABEL, enc, recipient_public_key]));
    let mut ss = Zeroizing::new([0u8; SHARED_SECRET_LENGTH]);
    hk.expand(&concat(&[LABEL, transcript.as_slice()]), ss.as_mut())
        .expect("32 bytes is a valid HKDF length");
    ss
}

/// Encapsulate a fresh shared secret to a suite-1 public key.
pub fn encapsulate(recipient_public_key: &[u8]) -> Result<Encapsulation> {
    let r = Zeroizing::new(random_array::<64>()?);
    encapsulate_derand(recipient_public_key, &r)
}

/// Encapsulate with caller-supplied randomness: ephemeral X25519 secret (32) || ML-KEM message (32).
///
/// For test vectors only. Reusing randomness breaks every security property.
pub fn encapsulate_derand(recipient_public_key: &[u8], randomness: &[u8; 64]) -> Result<Encapsulation> {
    let (rx, rk) = split_public_key(recipient_public_key)?;
    let mut eph = Zeroizing::new([0u8; 32]);
    eph.copy_from_slice(&randomness[..32]);
    let eph_public = x25519(*eph, X25519_BASEPOINT_BYTES);
    let ss_x = x25519_shared(&eph, rx)?;
    let ek = mlkem_encapsulation_key(rk)?;
    let m = Array::try_from(&randomness[32..]).expect("32 bytes");
    let (ct, ss_k) = ek.encapsulate_deterministic(&m);
    let enc = concat(&[&eph_public, ct.as_slice()]);
    let shared_secret = combine(ss_k.as_slice(), ss_x.as_ref(), &enc, recipient_public_key);
    Ok(Encapsulation { enc, shared_secret })
}

/// Recover the shared secret. ML-KEM decapsulation never fails (a bad ciphertext gives an unrelated secret,
/// FIPS 203 implicit rejection), so a changed `enc` shows up later as an AEAD failure, not here.
pub fn decapsulate(secret_key: &[u8], enc: &[u8]) -> Result<Zeroizing<[u8; SHARED_SECRET_LENGTH]>> {
    if enc.len() != ENC_LENGTH {
        return Err(Error::invalid(format!("encapsulation must be {ENC_LENGTH} bytes")));
    }
    let seed = Zeroizing::new(seed_array(secret_key)?);
    let e = expand_seed(&seed);
    let public_key = public_key_from(&e);
    let ss_x = x25519_shared(&e.x_secret, &enc[..X25519_PUBLIC])?;
    let ct = Ciphertext::try_from(&enc[X25519_PUBLIC..X25519_PUBLIC + MLKEM768_CIPHERTEXT]).expect("1088 bytes");
    let ss_k = e.kem.decapsulate(&ct);
    Ok(combine(ss_k.as_slice(), ss_x.as_ref(), enc, &public_key))
}

/// A short, stable fingerprint of a 1216-byte public key: the first 16 bytes of
/// SHA-256(SUITE || " fingerprint" || key).
pub fn fingerprint(public_key: &[u8]) -> Result<[u8; 16]> {
    split_public_key(public_key)?;
    let h = Sha256::digest(concat(&[SUITE.as_bytes(), b" fingerprint", public_key]));
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    Ok(out)
}
