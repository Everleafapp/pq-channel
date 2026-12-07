/**
 * Cipher suites and negotiation (crypto agility).
 *
 * The first header byte of a sealed box names its suite. Suite 1 is the v1 hybrid KEM of this package (X25519 +
 * ML-KEM-768 with an HKDF-SHA256 combiner). Suite 2 is X-Wing (X25519 + ML-KEM-768 with the SHA3-256 combiner of
 * draft-connolly-cfrg-xwing-kem-10), from @noble/post-quantum 0.7.1, where it is exported as `ml_kem768_x25519`.
 * Both use XChaCha20-Poly1305 for the payload.
 *
 * Suite 2 is opt-in on both sides: `seal` uses suite 1 unless asked, and `open` accepts only suite 1 unless the
 * caller lists suite 2 in `accept`. X-Wing is still an Internet-Draft; when it is final (or if it changes), a new
 * suite id is added rather than changing suite 2.
 *
 * Keys are per suite. A suite-1 and a suite-2 secret key are both 32-byte seeds, but they expand differently and
 * give different public keys; give each suite its own seed.
 */
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concat, utf8 } from "./bytes.js";
import { decapsulate as v1Decapsulate, encapsulate as v1Encapsulate, generateKeyPair as v1KeyPair, type Encapsulation, type KeyPair } from "./kem.js";
import { randomBytes } from "./random.js";
import { ENC_LENGTH, PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, SUITE } from "./suite.js";

export type SuiteId = 1 | 2;

export interface CipherSuite {
  id: SuiteId;
  name: string;
  /** "stable" suites may be used by default; "experimental" ones only when both sides opt in. */
  status: "stable" | "experimental";
  publicKeyLength: number;
  secretKeyLength: number;
  encLength: number;
  generateKeyPair(seed?: Uint8Array): KeyPair;
  encapsulate(recipientPublicKey: Uint8Array, randomness?: Uint8Array): Encapsulation;
  decapsulate(secretKey: Uint8Array, enc: Uint8Array): Uint8Array;
}

const xwing = ml_kem768_x25519;

export const SUITE_1: CipherSuite = {
  id: 1,
  name: SUITE,
  status: "stable",
  publicKeyLength: PUBLIC_KEY_LENGTH,
  secretKeyLength: SECRET_KEY_LENGTH,
  encLength: ENC_LENGTH,
  generateKeyPair: v1KeyPair,
  encapsulate: v1Encapsulate,
  decapsulate: v1Decapsulate,
};

export const SUITE_2: CipherSuite = {
  id: 2,
  name: "everleaf/pq-channel/v2 X-Wing (draft-connolly-cfrg-xwing-kem-10) XChaCha20-Poly1305",
  status: "experimental",
  publicKeyLength: xwing.lengths.publicKey!,
  secretKeyLength: xwing.lengths.secretKey!,
  encLength: xwing.lengths.cipherText!,
  generateKeyPair(seed?: Uint8Array): KeyPair {
    const s = seed ? Uint8Array.from(seed) : randomBytes(32);
    if (s.length !== 32) throw new Error("secret key must be 32 bytes");
    const k = xwing.keygen(s);
    return { publicKey: k.publicKey, secretKey: k.secretKey };
  },
  encapsulate(recipientPublicKey: Uint8Array, randomness?: Uint8Array): Encapsulation {
    if (recipientPublicKey.length !== xwing.lengths.publicKey) throw new Error(`public key must be ${xwing.lengths.publicKey} bytes`);
    const r = xwing.encapsulate(recipientPublicKey, randomness);
    return { enc: r.cipherText, sharedSecret: r.sharedSecret };
  },
  decapsulate(secretKey: Uint8Array, enc: Uint8Array): Uint8Array {
    if (enc.length !== xwing.lengths.cipherText) throw new Error(`encapsulation must be ${xwing.lengths.cipherText} bytes`);
    return xwing.decapsulate(enc, secretKey);
  },
};

export const SUITES: Readonly<Record<SuiteId, CipherSuite>> = { 1: SUITE_1, 2: SUITE_2 };

/** What this package offers by default, most preferred first. */
export const DEFAULT_SUITES: readonly SuiteId[] = [1];

export class NoCommonSuite extends Error {
  constructor(ours: readonly number[], theirs: readonly number[]) {
    super(`no common cipher suite (ours: ${ours.join(",") || "none"}; theirs: ${theirs.join(",") || "none"})`);
  }
}

export function suiteById(id: number): CipherSuite {
  const s = SUITES[id as SuiteId];
  if (!s) throw new Error(`unknown cipher suite ${id}`);
  return s;
}

/**
 * The suite to use: the first of OUR preferences that the peer also supports. Unknown ids on their side are
 * ignored (a newer peer may know more suites); unknown ids on our side are an error. Experimental suites are only
 * chosen when they are in our list, so the default list never picks one.
 */
export function negotiate(ours: readonly number[], theirs: readonly number[]): SuiteId {
  for (const id of ours) suiteById(id);
  const t = new Set(theirs);
  for (const id of ours) if (t.has(id)) return id as SuiteId;
  throw new NoCommonSuite(ours, theirs);
}

/** A suite list on the wire: count (1 byte) then one byte per id. */
export function encodeSuiteList(ids: readonly number[]): Uint8Array {
  if (ids.length === 0 || ids.length > 32) throw new Error("a suite list has 1 to 32 entries");
  for (const id of ids) if (!Number.isInteger(id) || id < 1 || id > 255) throw new Error(`bad suite id ${id}`);
  if (new Set(ids).size !== ids.length) throw new Error("duplicate suite id");
  return Uint8Array.from([ids.length, ...ids]);
}

export function decodeSuiteList(bytes: Uint8Array): number[] {
  if (bytes.length < 2 || bytes[0] === 0 || bytes.length !== 1 + bytes[0]) throw new Error("bad suite list");
  const ids = Array.from(bytes.subarray(1));
  if (new Set(ids).size !== ids.length) throw new Error("duplicate suite id");
  return ids;
}

/**
 * Anti-downgrade binding: a hash of both offered lists and the choice. Both sides feed it into their key schedule
 * (for example as KDF info); if an attacker removed a suite from either list in transit, the two sides compute
 * different transcripts and the session keys do not match.
 */
export function negotiationTranscript(initiator: readonly number[], responder: readonly number[], chosen: number): Uint8Array {
  return sha256(concat(utf8("everleaf/pq-channel suite negotiation"), encodeSuiteList(initiator), encodeSuiteList(responder), Uint8Array.from([chosen])));
}

