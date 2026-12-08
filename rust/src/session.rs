//! A two-way session after pairing, compatible with `session.ts`.
//!
//! ```text
//! frame = version(1) || kind(1) || counter(8, big-endian) || ciphertext(n + 16)
//! nonce = 16 zero bytes || counter
//! aad   = header || counter || session id
//! ```

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

use crate::bytes::concat;
use crate::error::{Error, Result};
use crate::suite::{kind, VERSION};

const HEADER: [u8; 2] = [VERSION, kind::FRAME];
const MAX_COUNTER: u64 = 1 << 63;

/// An encrypted session. Each direction has its own key; counters must go up.
pub struct Session {
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    send_counter: u64,
    last_received: Option<u64>,
    session_id: Vec<u8>,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("send_counter", &self.send_counter)
            .finish_non_exhaustive()
    }
}

fn nonce(counter: &[u8; 8]) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[16..].copy_from_slice(counter);
    n
}

impl Session {
    /// A session from two 32-byte keys and the session id.
    pub fn new(send_key: &[u8], recv_key: &[u8], session_id: &[u8]) -> Result<Self> {
        let k = |b: &[u8]| -> Result<Zeroizing<[u8; 32]>> {
            Ok(Zeroizing::new(
                b.try_into().map_err(|_| Error::invalid("session keys must be 32 bytes"))?,
            ))
        };
        Ok(Self {
            send_key: k(send_key)?,
            recv_key: k(recv_key)?,
            send_counter: 0,
            last_received: None,
            session_id: session_id.to_vec(),
        })
    }

    /// The session id.
    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }

    /// Encrypt one frame.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.send_counter >= MAX_COUNTER {
            return Err(Error::invalid("session exhausted; pair again"));
        }
        let c = self.send_counter.to_be_bytes();
        self.send_counter += 1;
        let cipher = XChaCha20Poly1305::new_from_slice(self.send_key.as_ref()).expect("32-byte key");
        let aad = concat(&[&HEADER, &c, &self.session_id]);
        let ct = cipher
            .encrypt(&nonce(&c).into(), Payload { msg: plaintext, aad: &aad })
            .expect("frame fits");
        Ok(concat(&[&HEADER, &c, &ct]))
    }

    /// Decrypt one frame. Fails on a changed, replayed or out-of-order frame.
    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < 2 + 8 + 16 || frame[..2] != HEADER {
            return Err(Error::decrypt("not a session frame"));
        }
        let c: [u8; 8] = frame[2..10].try_into().expect("8 bytes");
        let n = u64::from_be_bytes(c);
        if self.last_received.is_some_and(|last| n <= last) {
            return Err(Error::decrypt("replayed or out-of-order frame"));
        }
        let cipher = XChaCha20Poly1305::new_from_slice(self.recv_key.as_ref()).expect("32-byte key");
        let aad = concat(&[&HEADER, &c, &self.session_id]);
        let pt = cipher
            .decrypt(
                &nonce(&c).into(),
                Payload {
                    msg: &frame[10..],
                    aad: &aad,
                },
            )
            .map_err(|_| Error::decrypt_default())?;
        self.last_received = Some(n);
        Ok(pt)
    }
}
