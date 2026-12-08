//! ML-DSA-65 (FIPS 204) signatures and signed sealed boxes, compatible with `sign.ts`.
//!
//! Signatures are hedged (fresh randomness per signature) and use the ML-DSA context string
//! `everleaf/pq-channel/v1`. A signed box signs `"signed-seal" || fingerprint(recipient) || lp(context) || message`,
//! so it can't be re-sealed to someone else.
//!
//! Signing keys here are 32-byte seeds (FIPS 204 `xi`). The TypeScript package stores noble's 4032-byte expanded
//! secret key instead; [`SigningKeyPair::expanded_secret_key`] gives that form so a key made here can be used there.

use ml_dsa::signature::Keypair;
use ml_dsa::{ExpandedSigningKey, MlDsa65, Signature, SigningKey, VerifyingKey, B32};
use zeroize::Zeroizing;

use crate::bytes::{concat, lp};
use crate::error::{Error, Result};
use crate::kem::fingerprint;
use crate::random::random_array;
use crate::seal::{open_inner, seal_inner, SealOptions};
use crate::suite::kind;

/// ML-DSA-65 public key length.
pub const SIGN_PUBLIC_KEY_LENGTH: usize = 1952;
/// ML-DSA-65 signature length.
pub const SIGNATURE_LENGTH: usize = 3309;
/// ML-DSA-65 expanded secret key length (the TypeScript package's secret key form).
pub const SIGN_EXPANDED_SECRET_KEY_LENGTH: usize = 4032;
const DSA_CONTEXT: &[u8] = b"everleaf/pq-channel/v1";

/// An ML-DSA-65 key pair.
#[derive(Clone)]
pub struct SigningKeyPair {
    /// 1952-byte public key.
    pub public_key: Vec<u8>,
    /// 32-byte seed; wiped on drop.
    pub seed: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKeyPair").finish_non_exhaustive()
    }
}

fn signing_key(seed: &[u8; 32]) -> SigningKey<MlDsa65> {
    SigningKey::<MlDsa65>::from_seed(&B32::from(*seed))
}

impl SigningKeyPair {
    /// The 4032-byte expanded secret key, as the TypeScript package (noble) stores it.
    pub fn expanded_secret_key(&self) -> Zeroizing<Vec<u8>> {
        #[allow(deprecated)]
        let enc = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from(*self.seed)).to_expanded();
        Zeroizing::new(enc.to_vec())
    }
}

/// A new ML-DSA-65 key pair; pass a 32-byte seed for a deterministic one.
pub fn generate_signing_key_pair(seed: Option<&[u8]>) -> Result<SigningKeyPair> {
    let seed: [u8; 32] = match seed {
        Some(s) => s.try_into().map_err(|_| Error::invalid("signing seed must be 32 bytes"))?,
        None => random_array()?,
    };
    let sk = signing_key(&seed);
    let public_key = sk.verifying_key().encode().to_vec();
    Ok(SigningKeyPair {
        public_key,
        seed: Zeroizing::new(seed),
    })
}

/// Sign `message` (hedged, with the package's ML-DSA context string).
pub fn sign(seed: &[u8; 32], message: &[u8]) -> Result<Vec<u8>> {
    let rnd = Zeroizing::new(random_array::<32>()?);
    Ok(sign_with_rnd(seed, message, &rnd))
}

/// Sign with fixed per-signature randomness (`rnd` in FIPS 204). For test vectors only.
pub fn sign_with_rnd(seed: &[u8; 32], message: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
    let esk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from(*seed));
    // FIPS 204 Algorithm 2: M' = 0 || |ctx| || ctx || M
    let prefix = [0u8, DSA_CONTEXT.len() as u8];
    esk.sign_internal(&[&prefix, DSA_CONTEXT, message], &B32::from(*rnd))
        .encode()
        .to_vec()
}

/// Check a signature made by [`sign`] or the TypeScript `sign`.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk) = <&[u8; SIGN_PUBLIC_KEY_LENGTH]>::try_from(public_key) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&(*pk).into());
    let Ok(sig) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    vk.verify_with_context(message, DSA_CONTEXT, &sig)
}

fn signed_payload(recipient_public_key: &[u8], context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    Ok(concat(&[
        b"signed-seal",
        &fingerprint(recipient_public_key)?,
        &lp(context),
        message,
    ]))
}

/// Sign, then seal: only the receiver can read it, and they can check who sent it.
pub fn seal_signed(recipient_public_key: &[u8], message: &[u8], sender_seed: &[u8; 32], o: &SealOptions<'_>) -> Result<Vec<u8>> {
    let sig = sign(sender_seed, &signed_payload(recipient_public_key, o.context, message)?)?;
    seal_inner(recipient_public_key, &concat(&[&sig, message]), o, kind::SIGNED_SEAL, None)
}

pub(crate) fn seal_signed_derand(
    recipient_public_key: &[u8],
    message: &[u8],
    sender_seed: &[u8; 32],
    o: &SealOptions<'_>,
    rnd: &[u8; 32],
    randomness: &[u8; 64],
) -> Result<Vec<u8>> {
    let sig = sign_with_rnd(sender_seed, &signed_payload(recipient_public_key, o.context, message)?, rnd);
    seal_inner(
        recipient_public_key,
        &concat(&[&sig, message]),
        o,
        kind::SIGNED_SEAL,
        Some(randomness),
    )
}

/// Open a signed box and check the signature against the sender's ML-DSA-65 public key.
pub fn open_signed(
    recipient_secret_key: &[u8],
    recipient_public_key: &[u8],
    sealed: &[u8],
    sender_public_key: &[u8],
    o: &SealOptions<'_>,
) -> Result<Vec<u8>> {
    let inner = Zeroizing::new(open_inner(recipient_secret_key, sealed, o, kind::SIGNED_SEAL)?);
    if inner.len() < SIGNATURE_LENGTH {
        return Err(Error::decrypt("signed box too short"));
    }
    let (sig, message) = inner.split_at(SIGNATURE_LENGTH);
    let payload = signed_payload(recipient_public_key, o.context, message)
        .map_err(|_| Error::decrypt("signature does not match the expected sender"))?;
    if !verify(sender_public_key, &payload, sig) {
        return Err(Error::decrypt("signature does not match the expected sender"));
    }
    Ok(message.to_vec())
}
