/**
 * The one cipher suite of pq-channel v1. There is no negotiation: a peer either speaks this suite or the message is
 * rejected. Changing any primitive means a new version byte and a new suite string.
 *
 *   KEM   X25519 (RFC 7748)  +  ML-KEM-768 (NIST FIPS 203), combined with HKDF-SHA256 (RFC 5869)
 *   AEAD  XChaCha20-Poly1305
 *   SIG   ML-DSA-65 (NIST FIPS 204), optional
 */
export const VERSION = 1;
export const SUITE = "everleaf/pq-channel/v1 X25519+ML-KEM-768 HKDF-SHA256 XChaCha20-Poly1305";

export const X25519_PUBLIC = 32;
export const X25519_SECRET = 32;
export const MLKEM768_PUBLIC = 1184;
export const MLKEM768_CIPHERTEXT = 1088;
export const MLKEM768_SEED = 64;

/** A hybrid public key is the X25519 key followed by the ML-KEM-768 encapsulation key. */
export const PUBLIC_KEY_LENGTH = X25519_PUBLIC + MLKEM768_PUBLIC; // 1216
/** A hybrid secret key is one 32-byte seed; both component keys are derived from it. */
export const SECRET_KEY_LENGTH = 32;
/** The encapsulation: an ephemeral X25519 public key followed by the ML-KEM-768 ciphertext. */
export const ENC_LENGTH = X25519_PUBLIC + MLKEM768_CIPHERTEXT; // 1120
export const SHARED_SECRET_LENGTH = 32;

/** Message kinds (second header byte). */
export const KIND = {
  seal: 0x01,
  signedSeal: 0x02,
  note: 0x03,
  card: 0x04,
  pairOffer: 0x10,
  pairAnswer: 0x11,
  frame: 0x20,
} as const;
export type Kind = (typeof KIND)[keyof typeof KIND];
