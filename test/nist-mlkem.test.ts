/** NIST ACVP known-answer tests for ML-KEM-768 (FIPS 203), run against the exact library build we ship with. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { bytesToHex, concat, hexToBytes } from "../src/bytes.js";
import { vectors } from "./helpers.js";

interface Kem {
  keyGen: { tcId: number; d: string; z: string; ek: string; dk: string }[];
  encapsulation: { tcId: number; ek: string; m: string; c: string; k: string }[];
  decapsulation: { tcId: number; dk: string; c: string; k: string; testPassed: boolean; reason: string }[];
}
const v = vectors<Kem>("ml-kem-768.json");

test("ML-KEM-768 keyGen matches NIST ACVP", () => {
  assert.ok(v.keyGen.length >= 10);
  for (const t of v.keyGen) {
    const kp = ml_kem768.keygen(concat(hexToBytes(t.d), hexToBytes(t.z)));
    assert.equal(bytesToHex(kp.publicKey).toUpperCase(), t.ek, `tcId ${t.tcId} ek`);
    assert.equal(bytesToHex(kp.secretKey).toUpperCase(), t.dk, `tcId ${t.tcId} dk`);
  }
});

test("ML-KEM-768 encapsulation matches NIST ACVP", () => {
  for (const t of v.encapsulation) {
    const r = ml_kem768.encapsulate(hexToBytes(t.ek), hexToBytes(t.m));
    assert.equal(bytesToHex(r.cipherText).toUpperCase(), t.c, `tcId ${t.tcId} c`);
    assert.equal(bytesToHex(r.sharedSecret).toUpperCase(), t.k, `tcId ${t.tcId} k`);
  }
});

test("ML-KEM-768 decapsulation (valid and modified ciphertexts) matches NIST ACVP", () => {
  for (const t of v.decapsulation) {
    const k = ml_kem768.decapsulate(hexToBytes(t.c), hexToBytes(t.dk));
    // Implicit rejection: a modified ciphertext still yields the specified pseudo-random key.
    assert.equal(bytesToHex(k).toUpperCase(), t.k, `tcId ${t.tcId} (${t.reason})`);
  }
});
