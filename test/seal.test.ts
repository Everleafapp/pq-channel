import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair } from "../src/kem.js";
import { kindOf, open, seal, SEAL_OVERHEAD } from "../src/seal.js";
import { DecryptError } from "../src/aead.js";
import { armor, dearmor } from "../src/armor.js";
import { fromUtf8, utf8 } from "../src/bytes.js";
import { ENC_LENGTH, KIND } from "../src/suite.js";
import { flip } from "./helpers.js";

const kp = generateKeyPair();
const msg = utf8("pay 25 USDC to the vault, invoice 1042");

test("seal/open round trip, with and without context, aad and padding", () => {
  assert.equal(fromUtf8(open(kp.secretKey, seal(kp.publicKey, msg))), "pay 25 USDC to the vault, invoice 1042");
  const o = { context: "invoice:1042", aad: utf8("outer"), padBlock: 64 };
  const box = seal(kp.publicKey, msg, o);
  assert.equal(box.length, SEAL_OVERHEAD + 64);
  assert.equal(fromUtf8(open(kp.secretKey, box, o)), "pay 25 USDC to the vault, invoice 1042");
  assert.equal(open(kp.secretKey, seal(kp.publicKey, new Uint8Array(0))).length, 0);
});

test("empty and large messages", () => {
  const big = new Uint8Array(100_000).map((_, i) => i & 255);
  assert.deepEqual(open(kp.secretKey, seal(kp.publicKey, big)), big);
});

test("every region of the box is tamper-evident", () => {
  const box = seal(kp.publicKey, msg, { context: "c" });
  const positions = [0, 1, 2, 20, 31, 32, 100, 1 + ENC_LENGTH, 2 + ENC_LENGTH, box.length - 17, box.length - 1];
  for (const i of positions) {
    assert.throws(() => open(kp.secretKey, flip(box, i), { context: "c" }), DecryptError, `byte ${i}`);
  }
  assert.throws(() => open(kp.secretKey, box.subarray(0, box.length - 1), { context: "c" }), DecryptError);
  assert.throws(() => open(kp.secretKey, box.subarray(0, 10)), DecryptError);
});

test("wrong key, context, aad or kind fails", () => {
  const box = seal(kp.publicKey, msg, { context: "a", aad: utf8("x") });
  assert.throws(() => open(generateKeyPair().secretKey, box, { context: "a", aad: utf8("x") }), DecryptError);
  assert.throws(() => open(kp.secretKey, box, { context: "b", aad: utf8("x") }), DecryptError);
  assert.throws(() => open(kp.secretKey, box, { context: "a", aad: utf8("y") }), DecryptError);
  assert.throws(() => open(kp.secretKey, box, { context: "a" }), DecryptError);
  assert.throws(() => open(kp.secretKey, box, { context: "a", aad: utf8("x"), kind: KIND.note }), DecryptError);
  assert.equal(kindOf(box), KIND.seal);
});

test("padding hides the length inside one block", () => {
  const a = seal(kp.publicKey, utf8("123"), { padBlock: 32 });
  const b = seal(kp.publicKey, utf8("1234"), { padBlock: 32 });
  assert.equal(a.length, b.length);
});

test("armor round trip and wrong label", () => {
  const box = seal(kp.publicKey, msg);
  const t = armor("everleaf-box", box);
  assert.match(t, /^everleaf-box:[A-Za-z0-9_-]+$/);
  assert.deepEqual(dearmor("everleaf-box", t), box);
  assert.throws(() => dearmor("everleaf-note", t));
  assert.deepEqual(dearmor("everleaf-pk", armor("everleaf-pk", kp.publicKey)), kp.publicKey);
});
