/** XChaCha20-Poly1305 with keys and nonces derived by HKDF, so no nonce is ever chosen by hand. */
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { expand } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concat, lp, utf8, wipe } from "./bytes.js";

export const KEY_LENGTH = 32;
export const NONCE_LENGTH = 24;
export const TAG_LENGTH = 16;

export class DecryptError extends Error {
  constructor(message = "decryption failed: wrong key, wrong context, or the message was changed") {
    super(message);
    this.name = "DecryptError";
  }
}

/**
 * Derive a one-message key and nonce from a fresh KEM shared secret. The shared secret is only ever used for one
 * message, so a deterministic nonce is safe here.
 */
export function deriveMessageKey(sharedSecret: Uint8Array, purpose: string, context: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
  const okm = expand(sha256, sharedSecret, concat(utf8(purpose), lp(context)), KEY_LENGTH + NONCE_LENGTH);
  const key = okm.slice(0, KEY_LENGTH);
  const nonce = okm.slice(KEY_LENGTH);
  wipe(okm);
  return { key, nonce };
}

export function aeadEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
  return xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
}

export function aeadDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
  if (ciphertext.length < TAG_LENGTH) throw new DecryptError("ciphertext too short");
  try {
    return xchacha20poly1305(key, nonce, aad).decrypt(ciphertext);
  } catch {
    throw new DecryptError();
  }
}
