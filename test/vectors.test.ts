/** The library's own deterministic vectors (test/vectors/hybrid-v1.json) still match: the wire format hasn't drifted. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { decapsulate, encapsulate, generateKeyPair } from "../src/kem.js";
import { open, seal } from "../src/seal.js";
import { bytesToHex, hexToBytes } from "../src/bytes.js";
import { SUITE } from "../src/suite.js";
import { vectors } from "./helpers.js";

interface Case {
  seed: string;
  publicKey: string;
  randomness: string;
  enc: string;
  sharedSecret: string;
  message: string;
  context: string;
  padBlock: number | null;
  sealedBox: string;
}

test("hybrid-v1 vectors", () => {
  const v = vectors<{ suite: string; cases: Case[] }>("hybrid-v1.json");
  assert.equal(v.suite, SUITE);
  assert.equal(v.cases.length, 3);
  for (const c of v.cases) {
    const kp = generateKeyPair(hexToBytes(c.seed));
    assert.equal(bytesToHex(kp.publicKey), c.publicKey);
    const e = encapsulate(kp.publicKey, hexToBytes(c.randomness));
    assert.equal(bytesToHex(e.enc), c.enc);
    assert.equal(bytesToHex(e.sharedSecret), c.sharedSecret);
    assert.equal(bytesToHex(decapsulate(kp.secretKey, hexToBytes(c.enc))), c.sharedSecret);
    const o = { context: c.context, padBlock: c.padBlock ?? undefined };
    assert.equal(bytesToHex(seal(kp.publicKey, hexToBytes(c.message), { ...o, randomness: hexToBytes(c.randomness) })), c.sealedBox);
    assert.equal(bytesToHex(open(kp.secretKey, hexToBytes(c.sealedBox), o)), c.message);
  }
});
