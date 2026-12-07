import { test } from "node:test";
import assert from "node:assert/strict";
import { decapsulate, encapsulate, fingerprint, generateKeyPair, publicKeyOf } from "../src/kem.js";
import { bytesToHex, equalBytes } from "../src/bytes.js";
import { ENC_LENGTH, PUBLIC_KEY_LENGTH } from "../src/suite.js";
import { flip } from "./helpers.js";

const seed = (b: number) => new Uint8Array(32).fill(b);

test("key pair sizes and determinism from a seed", () => {
  const a = generateKeyPair(seed(1));
  const b = generateKeyPair(seed(1));
  const c = generateKeyPair(seed(2));
  assert.equal(a.publicKey.length, PUBLIC_KEY_LENGTH);
  assert.equal(a.secretKey.length, 32);
  assert.ok(equalBytes(a.publicKey, b.publicKey));
  assert.ok(!equalBytes(a.publicKey, c.publicKey));
  assert.ok(equalBytes(publicKeyOf(a.secretKey), a.publicKey));
  assert.notEqual(generateKeyPair().secretKey.join(), generateKeyPair().secretKey.join());
});

test("encapsulate/decapsulate round trip", () => {
  const kp = generateKeyPair();
  const { enc, sharedSecret } = encapsulate(kp.publicKey);
  assert.equal(enc.length, ENC_LENGTH);
  assert.equal(sharedSecret.length, 32);
  assert.ok(equalBytes(decapsulate(kp.secretKey, enc), sharedSecret));
});

test("each encapsulation is fresh", () => {
  const kp = generateKeyPair();
  const a = encapsulate(kp.publicKey);
  const b = encapsulate(kp.publicKey);
  assert.ok(!equalBytes(a.enc, b.enc));
  assert.ok(!equalBytes(a.sharedSecret, b.sharedSecret));
});

test("a wrong secret key gives a different shared secret", () => {
  const kp = generateKeyPair();
  const { enc, sharedSecret } = encapsulate(kp.publicKey);
  assert.ok(!equalBytes(decapsulate(generateKeyPair().secretKey, enc), sharedSecret));
});

test("changing either half of the encapsulation changes the shared secret", () => {
  const kp = generateKeyPair();
  const { enc, sharedSecret } = encapsulate(kp.publicKey);
  // X25519 half (flip a low bit; bit 255 is ignored by X25519 itself, but the transcript still changes)
  assert.ok(!equalBytes(decapsulate(kp.secretKey, flip(enc, 0)), sharedSecret));
  assert.ok(!equalBytes(decapsulate(kp.secretKey, flip(enc, 31, 0x80)), sharedSecret));
  // ML-KEM half (implicit rejection)
  assert.ok(!equalBytes(decapsulate(kp.secretKey, flip(enc, 40)), sharedSecret));
  assert.ok(!equalBytes(decapsulate(kp.secretKey, flip(enc, ENC_LENGTH - 1)), sharedSecret));
});

test("the shared secret depends on both components", () => {
  // Same X25519 ephemeral, different ML-KEM message -> different secret; and the reverse.
  const kp = generateKeyPair(seed(3));
  const r1 = new Uint8Array(64).fill(7);
  const r2 = Uint8Array.from(r1);
  r2[40] ^= 1;
  const r3 = Uint8Array.from(r1);
  r3[5] ^= 1;
  const a = encapsulate(kp.publicKey, r1).sharedSecret;
  assert.ok(!equalBytes(a, encapsulate(kp.publicKey, r2).sharedSecret));
  assert.ok(!equalBytes(a, encapsulate(kp.publicKey, r3).sharedSecret));
  assert.ok(equalBytes(a, encapsulate(kp.publicKey, r1).sharedSecret));
});

test("rejects bad lengths and a low-order X25519 key", () => {
  const kp = generateKeyPair();
  assert.throws(() => encapsulate(kp.publicKey.subarray(1)), /public key must be/);
  assert.throws(() => decapsulate(kp.secretKey, new Uint8Array(ENC_LENGTH - 1)), /encapsulation must be/);
  assert.throws(() => generateKeyPair(new Uint8Array(31)), /32 bytes/);
  const lowOrder = Uint8Array.from(kp.publicKey);
  lowOrder.fill(0, 0, 32); // the X25519 point 0 has order 4
  assert.throws(() => encapsulate(lowOrder), /X25519/);
  const enc = encapsulate(kp.publicKey).enc;
  enc.fill(0, 0, 32);
  assert.throws(() => decapsulate(kp.secretKey, enc), /X25519/);
});

test("fingerprint is 16 bytes and differs per key", () => {
  const a = fingerprint(generateKeyPair(seed(1)).publicKey);
  assert.equal(a.length, 16);
  assert.notEqual(bytesToHex(a), bytesToHex(fingerprint(generateKeyPair(seed(2)).publicKey)));
});
