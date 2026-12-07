/**
 * Sealed box: encrypt to a public key, with no prior contact and no sender key. Like libsodium's crypto_box_seal,
 * but the key exchange is hybrid X25519 + ML-KEM-768, so a recording made today can't be opened later by someone
 * with a quantum computer ("harvest now, decrypt later").
 *
 * Wire format (bytes):   version(1) || kind(1) || enc(1120) || ciphertext(n + 16)
 *
 * The key and nonce come from HKDF over the KEM shared secret and the caller's `context` string, and the header and
 * optional `aad` are authenticated. Opening with a different context, a different key, or a changed byte fails.
 */
import { aeadDecrypt, aeadEncrypt, DecryptError, deriveMessageKey } from "./aead.js";
import { concat, lp, utf8, wipe } from "./bytes.js";
import { decapsulate, encapsulate } from "./kem.js";
import { pad as padTo, unpad } from "./pad.js";
import { ENC_LENGTH, KIND, VERSION, type Kind } from "./suite.js";

export interface SealOptions {
  /** What this box is for, e.g. "card:4f1c..." or "note:solana:...". Must match on open. Default "". */
  context?: string | Uint8Array;
  /** Extra authenticated data that travels outside the box (it must be supplied again on open). */
  aad?: Uint8Array;
  /** Pad the plaintext to a multiple of this many bytes before encryption (hides the exact length). */
  padBlock?: number;
}

/** @internal */
export interface SealInternals extends SealOptions {
  kind?: Kind;
  randomness?: Uint8Array;
}

const HEADER_LENGTH = 2;
export const SEAL_OVERHEAD = HEADER_LENGTH + ENC_LENGTH + 16;

function ctx(c: string | Uint8Array | undefined): Uint8Array {
  return c === undefined ? new Uint8Array(0) : typeof c === "string" ? utf8(c) : c;
}

function aadFor(header: Uint8Array, aad: Uint8Array | undefined): Uint8Array {
  return concat(header, lp(aad ?? new Uint8Array(0)));
}

export function seal(recipientPublicKey: Uint8Array, plaintext: Uint8Array, o: SealInternals = {}): Uint8Array {
  const header = new Uint8Array([VERSION, o.kind ?? KIND.seal]);
  const { enc, sharedSecret } = encapsulate(recipientPublicKey, o.randomness);
  const { key, nonce } = deriveMessageKey(sharedSecret, "seal", concat(header, lp(ctx(o.context))));
  const body = o.padBlock ? padTo(plaintext, o.padBlock) : plaintext;
  const ct = aeadEncrypt(key, nonce, body, aadFor(header, o.aad));
  wipe(sharedSecret, key);
  return concat(header, enc, ct);
}

/** The kind byte of a box, without opening it. */
export function kindOf(box: Uint8Array): number {
  if (box.length < HEADER_LENGTH || box[0] !== VERSION) throw new DecryptError("not a pq-channel v1 message");
  return box[1];
}

export function open(recipientSecretKey: Uint8Array, box: Uint8Array, o: SealInternals = {}): Uint8Array {
  if (box.length < SEAL_OVERHEAD) throw new DecryptError("box too short");
  const kind = o.kind ?? KIND.seal;
  if (kindOf(box) !== kind) throw new DecryptError(`wrong message kind (expected ${kind}, got ${box[1]})`);
  const header = box.subarray(0, HEADER_LENGTH);
  const enc = box.subarray(HEADER_LENGTH, HEADER_LENGTH + ENC_LENGTH);
  let sharedSecret: Uint8Array;
  try {
    sharedSecret = decapsulate(recipientSecretKey, enc);
  } catch {
    throw new DecryptError();
  }
  const { key, nonce } = deriveMessageKey(sharedSecret, "seal", concat(header, lp(ctx(o.context))));
  const pt = aeadDecrypt(key, nonce, box.subarray(HEADER_LENGTH + ENC_LENGTH), aadFor(header, o.aad));
  wipe(sharedSecret, key);
  if (!o.padBlock) return pt;
  try {
    return unpad(pt).slice();
  } catch {
    throw new DecryptError("bad padding");
  }
}
