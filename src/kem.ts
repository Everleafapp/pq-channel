/**
 * Hybrid KEM: X25519 + ML-KEM-768, combined with HKDF-SHA256.
 *
 * The shared secret stays safe while EITHER component holds: a classical attacker must break ML-KEM, and a quantum
 * attacker (who can break X25519 with Shor's algorithm) still has to break ML-KEM-768. If a flaw is ever found in
 * ML-KEM, X25519 still protects against today's computers.
 *
 * Combiner (all inputs are fixed length except the label, so no ambiguity):
 *
 *   ikm       = ss_mlkem || ss_x25519
 *   prk       = HKDF-Extract(salt = SUITE, ikm)
 *   transcript= SHA-256( "hybrid-kem" || eph_x25519_pub || mlkem_ct || recipient_pub )
 *   ss        = HKDF-Expand(prk, info = "hybrid-kem" || transcript, 32)
 *
 * Binding the ciphertexts and the full recipient public key into the KDF means a ciphertext can't be replayed
 * against another key and a component can't be swapped out without changing the result.
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { expand, extract, hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concat, equalBytes, utf8, wipe } from "./bytes.js";
import { randomBytes } from "./random.js";
import {
  ENC_LENGTH,
  MLKEM768_CIPHERTEXT,
  MLKEM768_SEED,
  PUBLIC_KEY_LENGTH,
  SECRET_KEY_LENGTH,
  SHARED_SECRET_LENGTH,
  SUITE,
  X25519_PUBLIC,
  X25519_SECRET,
} from "./suite.js";

export interface KeyPair {
  /** 1216 bytes: X25519 public key (32) || ML-KEM-768 encapsulation key (1184). */
  publicKey: Uint8Array;
  /** 32-byte seed. Keep it secret; both component secret keys are derived from it. */
  secretKey: Uint8Array;
}

export interface Encapsulation {
  /** 1120 bytes to send to the key owner: ephemeral X25519 public key (32) || ML-KEM-768 ciphertext (1088). */
  enc: Uint8Array;
  /** 32-byte shared secret. Never send it. */
  sharedSecret: Uint8Array;
}

const KEYGEN_SALT = utf8(`${SUITE} keygen`);
const LABEL = utf8("hybrid-kem");
const ZERO32 = new Uint8Array(32);

interface Expanded {
  xSecret: Uint8Array;
  xPublic: Uint8Array;
  kemSecret: Uint8Array;
  kemPublic: Uint8Array;
}

function expandSeed(seed: Uint8Array): Expanded {
  if (seed.length !== SECRET_KEY_LENGTH) throw new Error(`secret key must be ${SECRET_KEY_LENGTH} bytes`);
  const okm = hkdf(sha256, seed, KEYGEN_SALT, utf8("x25519 || ml-kem-768 seed"), X25519_SECRET + MLKEM768_SEED);
  const xSecret = okm.slice(0, X25519_SECRET);
  const kemSeed = okm.slice(X25519_SECRET);
  const kem = ml_kem768.keygen(kemSeed);
  wipe(okm, kemSeed);
  return { xSecret, xPublic: x25519.getPublicKey(xSecret), kemSecret: kem.secretKey, kemPublic: kem.publicKey };
}

/** A new key pair. Pass a 32-byte seed for a deterministic one (tests, or a seed you already store safely). */
export function generateKeyPair(seed?: Uint8Array): KeyPair {
  const secretKey = seed ? Uint8Array.from(seed) : randomBytes(SECRET_KEY_LENGTH);
  const e = expandSeed(secretKey);
  const publicKey = concat(e.xPublic, e.kemPublic);
  wipe(e.xSecret, e.kemSecret);
  return { publicKey, secretKey };
}

/** The public key that belongs to a secret key. */
export function publicKeyOf(secretKey: Uint8Array): Uint8Array {
  return generateKeyPair(secretKey).publicKey;
}

export function splitPublicKey(publicKey: Uint8Array): { x25519: Uint8Array; mlkem: Uint8Array } {
  if (publicKey.length !== PUBLIC_KEY_LENGTH) throw new Error(`public key must be ${PUBLIC_KEY_LENGTH} bytes`);
  return { x25519: publicKey.subarray(0, X25519_PUBLIC), mlkem: publicKey.subarray(X25519_PUBLIC) };
}

function x25519Shared(secret: Uint8Array, pub: Uint8Array): Uint8Array {
  let ss: Uint8Array;
  try {
    ss = x25519.getSharedSecret(secret, pub);
  } catch {
    throw new Error("invalid X25519 public key");
  }
  // RFC 7748 section 6.1: reject the all-zero output of a low-order point.
  if (equalBytes(ss, ZERO32)) throw new Error("invalid X25519 public key (low order)");
  return ss;
}

export function combine(ssMlkem: Uint8Array, ssX25519: Uint8Array, enc: Uint8Array, recipientPublicKey: Uint8Array): Uint8Array {
  const prk = extract(sha256, concat(ssMlkem, ssX25519), utf8(SUITE));
  const transcript = sha256(concat(LABEL, enc, recipientPublicKey));
  const ss = expand(sha256, prk, concat(LABEL, transcript), SHARED_SECRET_LENGTH);
  wipe(prk);
  return ss;
}

/**
 * Encapsulate a fresh shared secret to a public key. `randomness` (64 bytes: ephemeral X25519 secret || ML-KEM
 * message) is for test vectors only; leave it out in real use.
 */
export function encapsulate(recipientPublicKey: Uint8Array, randomness?: Uint8Array): Encapsulation {
  const { x25519: rx, mlkem: rk } = splitPublicKey(recipientPublicKey);
  if (randomness && randomness.length !== 64) throw new Error("randomness must be 64 bytes");
  const r = randomness ? Uint8Array.from(randomness) : randomBytes(64);
  const ephSecret = r.slice(0, 32);
  const ephPublic = x25519.getPublicKey(ephSecret);
  const ssX = x25519Shared(ephSecret, rx);
  let kem: { cipherText: Uint8Array; sharedSecret: Uint8Array };
  try {
    kem = ml_kem768.encapsulate(rk, r.slice(32));
  } catch {
    throw new Error("invalid ML-KEM-768 public key");
  }
  const enc = concat(ephPublic, kem.cipherText);
  const sharedSecret = combine(kem.sharedSecret, ssX, enc, recipientPublicKey);
  wipe(r, ephSecret, ssX, kem.sharedSecret);
  return { enc, sharedSecret };
}

/**
 * Recover the shared secret. ML-KEM decapsulation never fails (a bad ciphertext gives an unrelated random-looking
 * secret, FIPS 203 implicit rejection), so a tampered `enc` shows up later as an AEAD failure, not here.
 */
export function decapsulate(secretKey: Uint8Array, enc: Uint8Array): Uint8Array {
  if (enc.length !== ENC_LENGTH) throw new Error(`encapsulation must be ${ENC_LENGTH} bytes`);
  const e = expandSeed(secretKey);
  const publicKey = concat(e.xPublic, e.kemPublic);
  const ssX = x25519Shared(e.xSecret, enc.subarray(0, X25519_PUBLIC));
  const ssK = ml_kem768.decapsulate(enc.subarray(X25519_PUBLIC, X25519_PUBLIC + MLKEM768_CIPHERTEXT), e.kemSecret);
  const ss = combine(ssK, ssX, enc, publicKey);
  wipe(e.xSecret, e.kemSecret, ssX, ssK);
  return ss;
}

/** A short, stable fingerprint of a public key: first 16 bytes of SHA-256, for display and key pinning. */
export function fingerprint(publicKey: Uint8Array): Uint8Array {
  splitPublicKey(publicKey);
  return sha256(concat(utf8(`${SUITE} fingerprint`), publicKey)).slice(0, 16);
}
