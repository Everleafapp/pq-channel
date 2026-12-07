import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair } from "../src/kem.js";
import { generateSigningKeyPair, openSigned, sealSigned, sign, verify, SIGN_PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH } from "../src/sign.js";
import { open, seal } from "../src/seal.js";
import { KIND } from "../src/suite.js";
import { DecryptError } from "../src/aead.js";
import { fromUtf8, utf8 } from "../src/bytes.js";
import { flip } from "./helpers.js";

const alice = generateSigningKeyPair();
const bob = generateKeyPair();

test("ML-DSA-65 key and signature sizes; sign/verify", () => {
  assert.equal(alice.publicKey.length, SIGN_PUBLIC_KEY_LENGTH);
  const sig = sign(alice.secretKey, utf8("hello"));
  assert.equal(sig.length, SIGNATURE_LENGTH);
  assert.ok(verify(alice.publicKey, utf8("hello"), sig));
  assert.ok(!verify(alice.publicKey, utf8("hellO"), sig));
  assert.ok(!verify(alice.publicKey, utf8("hello"), flip(sig, 100)));
  assert.ok(!verify(generateSigningKeyPair().publicKey, utf8("hello"), sig));
  assert.ok(!verify(alice.publicKey, utf8("hello"), sig.subarray(1)));
});

test("signed seal: right sender opens, wrong sender is rejected", () => {
  const box = sealSigned(bob.publicKey, utf8("invoice 7"), alice.secretKey, { context: "n" });
  assert.equal(fromUtf8(openSigned(bob.secretKey, bob.publicKey, box, alice.publicKey, { context: "n" })), "invoice 7");
  assert.throws(() => openSigned(bob.secretKey, bob.publicKey, box, generateSigningKeyPair().publicKey, { context: "n" }), /signature/);
  assert.throws(() => openSigned(bob.secretKey, bob.publicKey, box, alice.publicKey, { context: "m" }), DecryptError);
});

test("a plain sealed box can't pass as a signed one", () => {
  const plain = seal(bob.publicKey, utf8("x"));
  assert.throws(() => openSigned(bob.secretKey, bob.publicKey, plain, alice.publicKey), DecryptError);
});

test("a signed message can't be re-sealed to another receiver", () => {
  // Carol opens a box meant for her, takes the signature + message, and re-seals the same bytes to Dave.
  const carol = generateKeyPair();
  const dave = generateKeyPair();
  const box = sealSigned(carol.publicKey, utf8("pay carol"), alice.secretKey);
  const inner = open(carol.secretKey, box, { kind: KIND.signedSeal });
  const resealed = seal(dave.publicKey, inner, { kind: KIND.signedSeal });
  // The signature covers Carol's key fingerprint, so it does not verify for Dave.
  assert.throws(() => openSigned(dave.secretKey, dave.publicKey, resealed, alice.publicKey), /signature/);
  // Same for a context change.
  const inner2 = open(carol.secretKey, sealSigned(carol.publicKey, utf8("x"), alice.secretKey, { context: "a" }), { kind: KIND.signedSeal, context: "a" });
  const moved = seal(carol.publicKey, inner2, { kind: KIND.signedSeal, context: "b" });
  assert.throws(() => openSigned(carol.secretKey, carol.publicKey, moved, alice.publicKey, { context: "b" }), /signature/);
});
