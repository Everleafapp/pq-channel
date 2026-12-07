/**
 * Optional ML-DSA-65 (NIST FIPS 204) signatures, for when the receiver must know WHO sent a box (a sealed box alone
 * only proves it was made for the receiver). Signatures are domain-separated with the ML-DSA context string, and a
 * signed box also binds the receiver's key fingerprint, so a signed message can't be re-sealed to someone else.
 */
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { concat, lp, utf8 } from "./bytes.js";
import { DecryptError } from "./aead.js";
import { fingerprint } from "./kem.js";
import { open, seal, type SealOptions } from "./seal.js";
import { randomBytes } from "./random.js";
import { KIND } from "./suite.js";

export const SIGN_PUBLIC_KEY_LENGTH = 1952;
export const SIGNATURE_LENGTH = 3309;
const DSA_CONTEXT = utf8("everleaf/pq-channel/v1");

export interface SigningKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** A new ML-DSA-65 key pair; pass a 32-byte seed for a deterministic one. */
export function generateSigningKeyPair(seed?: Uint8Array): SigningKeyPair {
  const s = seed ?? randomBytes(32);
  if (s.length !== 32) throw new Error("signing seed must be 32 bytes");
  return ml_dsa65.keygen(s);
}

export function sign(secretKey: Uint8Array, message: Uint8Array): Uint8Array {
  return ml_dsa65.sign(message, secretKey, { context: DSA_CONTEXT });
}

export function verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    return ml_dsa65.verify(signature, message, publicKey, { context: DSA_CONTEXT });
  } catch {
    return false;
  }
}

function signedPayload(recipientPublicKey: Uint8Array, context: string | Uint8Array | undefined, message: Uint8Array): Uint8Array {
  const c = context === undefined ? new Uint8Array(0) : typeof context === "string" ? utf8(context) : context;
  return concat(utf8("signed-seal"), fingerprint(recipientPublicKey), lp(c), message);
}

/** Sign, then seal: only the receiver can read it, and they can check it came from `senderSigningKey`. */
export function sealSigned(recipientPublicKey: Uint8Array, message: Uint8Array, senderSigningKey: Uint8Array, o: SealOptions = {}): Uint8Array {
  const sig = sign(senderSigningKey, signedPayload(recipientPublicKey, o.context, message));
  return seal(recipientPublicKey, concat(sig, message), { ...o, kind: KIND.signedSeal });
}

/** Open a signed box and check the signature against the sender's ML-DSA-65 public key. Throws if either fails. */
export function openSigned(
  recipientSecretKey: Uint8Array,
  recipientPublicKey: Uint8Array,
  box: Uint8Array,
  senderPublicKey: Uint8Array,
  o: SealOptions = {},
): Uint8Array {
  const inner = open(recipientSecretKey, box, { ...o, kind: KIND.signedSeal });
  if (inner.length < SIGNATURE_LENGTH) throw new DecryptError("signed box too short");
  const sig = inner.subarray(0, SIGNATURE_LENGTH);
  const message = inner.slice(SIGNATURE_LENGTH);
  if (!verify(senderPublicKey, signedPayload(recipientPublicKey, o.context, message), sig)) {
    throw new DecryptError("signature does not match the expected sender");
  }
  return message;
}
