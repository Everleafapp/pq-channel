//! Device pairing over a QR code or a typed code, compatible with `pairing.ts`.
//!
//! ```text
//! offer  = 1 || 0x10 || session_id(16) || created_at(8, BE) || label_len(1) || label || public_key(1216)
//! answer = 1 || 0x11 || session_id(16) || enc(1120) || responder_public_key(1216) || tag(32) || label_len(1) || label
//! transcript = SHA-256("pairing transcript" || lp(offer) || lp(responder_pk) || lp(enc) || lp(responder_label))
//! prk = HKDF-Extract(salt = SUITE || " pairing", ss)
//! i2r || r2i || confirm || sas64 = HKDF-Expand(prk, "pairing keys" || transcript, 104)
//! tag = HMAC-SHA256(confirm, "responder confirms" || transcript)
//! SAS = u64be(sas64) mod 10^6, six digits
//! ```

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bytes::{concat, ct_eq, from_utf8, is_js_space, lp};
use crate::error::{Error, Result};
use crate::kem::{decapsulate, encapsulate, encapsulate_derand, generate_key_pair, split_public_key, KeyPair};
use crate::random::random_array;
use crate::session::Session;
use crate::suite::{kind, ENC_LENGTH, PUBLIC_KEY_LENGTH, SUITE, VERSION};

/// How long an offer may be answered, in seconds.
pub const OFFER_TTL_SECONDS: u64 = 300;
const SESSION_ID_LENGTH: usize = 16;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A decoded pairing offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingOffer {
    /// Random 16-byte session id.
    pub session_id: [u8; 16],
    /// The offer's one-time hybrid public key.
    pub public_key: Vec<u8>,
    /// Unix seconds.
    pub created_at: u64,
    /// A short label, at most 32 bytes.
    pub label: String,
}

/// An offer the initiator keeps until the answer comes back.
#[derive(Debug)]
pub struct PendingOffer {
    /// The offer.
    pub offer: PairingOffer,
    /// The offer as bytes (armor with `everleaf-pair` for the QR code).
    pub bytes: Vec<u8>,
    /// The short typed code.
    pub code: String,
    /// The offer's key pair; drop it after the answer.
    pub key_pair: KeyPair,
}

/// The outcome of a pairing, on either side.
#[derive(Debug)]
pub struct PairingResult {
    /// The encrypted session.
    pub session: Session,
    /// Six digits both screens must show.
    pub sas: String,
    /// The other device's public key. Trust it only after the SAS matched.
    pub peer_public_key: Vec<u8>,
    /// The session id.
    pub session_id: [u8; 16],
    /// The other side's label (initiator side only; empty on the responder).
    pub peer_label: String,
}

fn now_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Crockford base32 of the first 40 bits of the session id, as `XXXX-XXXX`.
pub fn code_for(session_id: &[u8]) -> String {
    let mut v: u64 = 0;
    for &b in &session_id[..5] {
        v = (v << 8) | u64::from(b);
    }
    let mut s = [0u8; 8];
    for i in (0..8).rev() {
        s[i] = CROCKFORD[(v & 31) as usize];
        v >>= 5;
    }
    let s = core::str::from_utf8(&s).expect("ASCII");
    format!("{}-{}", &s[..4], &s[4..])
}

/// Normalise a typed code (case, O to 0, I and L to 1, dashes and spaces). `None` if it can't be a code.
pub fn normalize_code(typed: &str) -> Option<String> {
    let mut s = String::new();
    for c in typed.to_uppercase().chars() {
        if c == '-' || is_js_space(c) {
            continue;
        }
        s.push(match c {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        });
    }
    let ok = s.len() == 8 && s.bytes().all(|b| CROCKFORD.contains(&b));
    ok.then(|| format!("{}-{}", &s[..4], &s[4..]))
}

fn encode_offer(o: &PairingOffer) -> Result<Vec<u8>> {
    let label = o.label.as_bytes();
    if label.len() > 32 {
        return Err(Error::invalid("label must be at most 32 bytes"));
    }
    Ok(concat(&[
        &[VERSION, kind::PAIR_OFFER],
        &o.session_id,
        &o.created_at.to_be_bytes(),
        &[label.len() as u8],
        label,
        &o.public_key,
    ]))
}

/// Parse an offer.
pub fn decode_offer(bytes: &[u8]) -> Result<PairingOffer> {
    let min = 2 + SESSION_ID_LENGTH + 8 + 1 + PUBLIC_KEY_LENGTH;
    if bytes.len() < min || bytes[0] != VERSION || bytes[1] != kind::PAIR_OFFER {
        return Err(Error::invalid("not a pairing offer"));
    }
    let session_id: [u8; 16] = bytes[2..18].try_into().expect("16 bytes");
    let created_at = u64::from_be_bytes(bytes[18..26].try_into().expect("8 bytes"));
    let n = bytes[26] as usize;
    if bytes.len() != min + n {
        return Err(Error::invalid("not a pairing offer (length)"));
    }
    let label = from_utf8(&bytes[27..27 + n])?;
    let public_key = bytes[27 + n..].to_vec();
    split_public_key(&public_key)?;
    Ok(PairingOffer {
        session_id,
        public_key,
        created_at,
        label,
    })
}

/// Options for [`create_offer`].
#[derive(Clone, Debug, Default)]
pub struct OfferOptions<'a> {
    /// Unix seconds (tests). Default: the system clock.
    pub now: Option<u64>,
    /// Seed for the offer key pair (tests).
    pub seed: Option<&'a [u8]>,
    /// Session id (tests).
    pub session_id: Option<[u8; 16]>,
}

/// Step 1, on the initiator.
pub fn create_offer(label: &str, o: &OfferOptions<'_>) -> Result<PendingOffer> {
    let key_pair = generate_key_pair(o.seed)?;
    let session_id = match o.session_id {
        Some(s) => s,
        None => random_array()?,
    };
    let offer = PairingOffer {
        session_id,
        public_key: key_pair.public_key.clone(),
        created_at: o.now.unwrap_or_else(now_sec),
        label: label.to_string(),
    };
    let bytes = encode_offer(&offer)?;
    Ok(PendingOffer {
        code: code_for(&offer.session_id),
        offer,
        bytes,
        key_pair,
    })
}

struct Derived {
    i2r: Zeroizing<[u8; 32]>,
    r2i: Zeroizing<[u8; 32]>,
    confirm: Zeroizing<[u8; 32]>,
    sas: String,
}

fn derive(shared_secret: &[u8], transcript: &[u8]) -> Derived {
    let salt = concat(&[SUITE.as_bytes(), b" pairing"]);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = Zeroizing::new([0u8; 104]);
    hk.expand(&concat(&[b"pairing keys", transcript]), okm.as_mut())
        .expect("104 bytes is a valid HKDF length");
    let take = |a: usize| -> Zeroizing<[u8; 32]> { Zeroizing::new(okm[a..a + 32].try_into().expect("32 bytes")) };
    let sas_num = u64::from_be_bytes(okm[96..104].try_into().expect("8 bytes")) % 1_000_000;
    Derived {
        i2r: take(0),
        r2i: take(32),
        confirm: take(64),
        sas: format!("{sas_num:06}"),
    }
}

fn transcript_of(offer_bytes: &[u8], responder_public_key: &[u8], enc: &[u8], responder_label: &str) -> [u8; 32] {
    Sha256::digest(concat(&[
        b"pairing transcript",
        &lp(offer_bytes),
        &lp(responder_public_key),
        &lp(enc),
        &lp(responder_label.as_bytes()),
    ]))
    .into()
}

fn confirm_tag(confirm: &[u8], transcript: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(confirm).expect("any key length");
    mac.update(b"responder confirms");
    mac.update(transcript);
    mac.finalize().into_bytes().into()
}

/// Options for [`answer_offer`].
#[derive(Clone, Debug, Default)]
pub struct AnswerOptions<'a> {
    /// This device's label, at most 32 bytes.
    pub label: &'a str,
    /// Unix seconds (tests).
    pub now: Option<u64>,
    /// The code the user typed, if the offer came from a relay.
    pub expect_code: Option<&'a str>,
    /// Encapsulation randomness (tests only).
    pub randomness: Option<&'a [u8; 64]>,
}

/// Step 2, on the responder: returns the answer bytes and the result.
pub fn answer_offer(offer_bytes: &[u8], device_key_pair: &KeyPair, o: &AnswerOptions<'_>) -> Result<(Vec<u8>, PairingResult)> {
    let offer = decode_offer(offer_bytes)?;
    let now = o.now.unwrap_or_else(now_sec);
    if now > offer.created_at.saturating_add(OFFER_TTL_SECONDS) {
        return Err(Error::invalid("pairing offer has expired; make a new one"));
    }
    if offer.created_at > now.saturating_add(60) {
        return Err(Error::invalid("pairing offer is from the future; check the clocks"));
    }
    if let Some(typed) = o.expect_code {
        if normalize_code(typed).as_deref() != Some(code_for(&offer.session_id).as_str()) {
            return Err(Error::invalid("this offer does not match the typed code"));
        }
    }
    let label = o.label.as_bytes();
    if label.len() > 32 {
        return Err(Error::invalid("label must be at most 32 bytes"));
    }
    let e = match o.randomness {
        Some(r) => encapsulate_derand(&offer.public_key, r)?,
        None => encapsulate(&offer.public_key)?,
    };
    let t = transcript_of(offer_bytes, &device_key_pair.public_key, &e.enc, o.label);
    let d = derive(e.shared_secret.as_ref(), &t);
    let tag = confirm_tag(d.confirm.as_ref(), &t);
    let answer = concat(&[
        &[VERSION, kind::PAIR_ANSWER],
        &offer.session_id,
        &e.enc,
        &device_key_pair.public_key,
        &tag,
        &[label.len() as u8],
        label,
    ]);
    let session = Session::new(d.r2i.as_ref(), d.i2r.as_ref(), &offer.session_id)?;
    Ok((
        answer,
        PairingResult {
            session,
            sas: d.sas,
            peer_public_key: offer.public_key,
            session_id: offer.session_id,
            peer_label: offer.label,
        },
    ))
}

/// Step 3, on the initiator. Fails if the answer doesn't belong to this offer or was changed on the way.
pub fn accept_answer(pending: &PendingOffer, answer: &[u8], now: Option<u64>) -> Result<PairingResult> {
    let head = 2 + SESSION_ID_LENGTH + ENC_LENGTH + PUBLIC_KEY_LENGTH + 32 + 1;
    if answer.len() < head || answer[0] != VERSION || answer[1] != kind::PAIR_ANSWER {
        return Err(Error::invalid("not a pairing answer"));
    }
    if now.unwrap_or_else(now_sec) > pending.offer.created_at.saturating_add(OFFER_TTL_SECONDS) {
        return Err(Error::invalid("pairing offer has expired; make a new one"));
    }
    let mut p = 2;
    let mut take = |n: usize| {
        let s = &answer[p..p + n];
        p += n;
        s
    };
    let session_id = take(SESSION_ID_LENGTH);
    if !ct_eq(session_id, &pending.offer.session_id) {
        return Err(Error::invalid("answer is for another pairing session"));
    }
    let enc = take(ENC_LENGTH);
    let peer_public_key = take(PUBLIC_KEY_LENGTH).to_vec();
    let tag = take(32);
    let n = take(1)[0] as usize;
    if answer.len() != head + n {
        return Err(Error::invalid("not a pairing answer (length)"));
    }
    let peer_label = from_utf8(&answer[head..])?;
    let ss = decapsulate(pending.key_pair.secret_key.as_ref(), enc)?;
    let t = transcript_of(&pending.bytes, &peer_public_key, enc, &peer_label);
    let d = derive(ss.as_ref(), &t);
    if !ct_eq(tag, &confirm_tag(d.confirm.as_ref(), &t)) {
        return Err(Error::invalid("pairing answer failed key confirmation"));
    }
    let session = Session::new(d.i2r.as_ref(), d.r2i.as_ref(), &pending.offer.session_id)?;
    Ok(PairingResult {
        session,
        sas: d.sas,
        peer_public_key,
        session_id: pending.offer.session_id,
        peer_label,
    })
}
