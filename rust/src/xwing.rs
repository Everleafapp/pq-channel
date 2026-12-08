//! Suite 2: X-Wing (draft-connolly-cfrg-xwing-kem-10), built from the same ML-KEM-768 and X25519 crates as suite 1.
//!
//! ```text
//! keygen:  expanded = SHAKE256(sk, 96); (dk_M, pk_M) = ML-KEM-768.KeyGen(expanded[0..64]);
//!          sk_X = expanded[64..96]; pk_X = X25519(sk_X, 9); pk = pk_M || pk_X
//! encaps:  (ct_M, ss_M) = ML-KEM-768.Encaps(pk_M, r[0..32]); ek_X = r[32..64]; ct_X = X25519(ek_X, 9)
//!          ss_X = X25519(ek_X, pk_X); ct = ct_M || ct_X
//! ss       = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")
//! ```
//!
//! An all-zero X25519 result (a low-order point) is refused, as the TypeScript package (noble) does. The tests check
//! this module against RustCrypto's `x-wing` crate and against the TypeScript package.

use ml_kem::array::Array;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey};
use ml_kem::{Decapsulate, KeyExport};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::concat;
use crate::error::{Error, Result};
use crate::kem::{mlkem_encapsulation_key, seed_array, x25519_shared, Encapsulation, KeyPair};
use crate::random::random_array;
use crate::suite::{MLKEM768_CIPHERTEXT, MLKEM768_PUBLIC};

/// X-Wing public key length.
pub const PUBLIC_KEY_LENGTH: usize = 1216;
/// X-Wing ciphertext length.
pub const CIPHERTEXT_LENGTH: usize = 1120;
const LABEL: &[u8; 6] = br"\.//^\";

struct Expanded {
    dk: DecapsulationKey,
    sk_x: Zeroizing<[u8; 32]>,
    pk_x: [u8; 32],
}

fn expand(seed: &[u8; 32]) -> Expanded {
    let mut xof = Shake256::default();
    xof.update(seed);
    let mut reader = xof.finalize_xof();
    let mut kem_seed: Array<u8, _> = Array::default();
    reader.read(&mut kem_seed);
    let dk = DecapsulationKey::from_seed(kem_seed);
    kem_seed.zeroize();
    let mut sk_x = Zeroizing::new([0u8; 32]);
    reader.read(sk_x.as_mut());
    let pk_x = x25519(*sk_x, X25519_BASEPOINT_BYTES);
    Expanded { dk, sk_x, pk_x }
}

fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_m);
    Digest::update(&mut h, ss_x);
    Digest::update(&mut h, ct_x);
    Digest::update(&mut h, pk_x);
    Digest::update(&mut h, LABEL);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    out
}

/// A new X-Wing key pair; the secret key is the 32-byte seed.
pub fn generate_key_pair(seed: Option<&[u8]>) -> Result<KeyPair> {
    let secret_key = Zeroizing::new(match seed {
        Some(s) => seed_array(s)?,
        None => random_array()?,
    });
    let e = expand(&secret_key);
    let pk_m = e.dk.encapsulation_key().to_bytes();
    Ok(KeyPair {
        public_key: concat(&[pk_m.as_slice(), &e.pk_x]),
        secret_key,
    })
}

/// Encapsulate to an X-Wing public key.
pub fn encapsulate(public_key: &[u8]) -> Result<Encapsulation> {
    let r = Zeroizing::new(random_array::<64>()?);
    encapsulate_derand(public_key, &r)
}

/// Encapsulate with caller-supplied randomness: ML-KEM message (32) || ephemeral X25519 secret (32).
///
/// For test vectors only.
pub fn encapsulate_derand(public_key: &[u8], randomness: &[u8; 64]) -> Result<Encapsulation> {
    if public_key.len() != PUBLIC_KEY_LENGTH {
        return Err(Error::invalid(format!("public key must be {PUBLIC_KEY_LENGTH} bytes")));
    }
    let (pk_m, pk_x) = public_key.split_at(MLKEM768_PUBLIC);
    let ek = mlkem_encapsulation_key(pk_m)?;
    let m = Array::try_from(&randomness[..32]).expect("32 bytes");
    let (ct_m, ss_m) = ek.encapsulate_deterministic(&m);
    let mut ek_x = Zeroizing::new([0u8; 32]);
    ek_x.copy_from_slice(&randomness[32..]);
    let ct_x = x25519(*ek_x, X25519_BASEPOINT_BYTES);
    let ss_x = x25519_shared(&ek_x, pk_x)?;
    let shared_secret = combiner(ss_m.as_slice(), ss_x.as_ref(), &ct_x, pk_x);
    Ok(Encapsulation {
        enc: concat(&[ct_m.as_slice(), &ct_x]),
        shared_secret,
    })
}

/// Decapsulate an X-Wing ciphertext.
pub fn decapsulate(secret_key: &[u8], enc: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if enc.len() != CIPHERTEXT_LENGTH {
        return Err(Error::invalid(format!("encapsulation must be {CIPHERTEXT_LENGTH} bytes")));
    }
    let seed = Zeroizing::new(seed_array(secret_key)?);
    let e = expand(&seed);
    let (ct_m, ct_x) = enc.split_at(MLKEM768_CIPHERTEXT);
    let ct = Ciphertext::try_from(ct_m).expect("1088 bytes");
    let ss_m = e.dk.decapsulate(&ct);
    let ss_x = x25519_shared(&e.sk_x, ct_x)?;
    Ok(combiner(ss_m.as_slice(), ss_x.as_ref(), ct_x, &e.pk_x))
}
