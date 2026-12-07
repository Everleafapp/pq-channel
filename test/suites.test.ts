import { test } from "node:test";
import assert from "node:assert/strict";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { DecryptError } from "../src/aead.js";
import { open, seal, suiteOf } from "../src/seal.js";
import { decodeSuiteList, DEFAULT_SUITES, encodeSuiteList, negotiate, negotiationTranscript, NoCommonSuite, SUITE_1, SUITE_2 } from "../src/suites.js";
import { generateKeyPair } from "../src/kem.js";

const bytes = (n: number, b: number) => new Uint8Array(n).fill(b);
const msg = new TextEncoder().encode("hello, suite negotiation");

test("negotiation: our preference order wins, unknown peer ids are ignored, no overlap fails", () => {
  assert.equal(negotiate([2, 1], [1, 2]), 2);
  assert.equal(negotiate([1, 2], [2, 1]), 1);
  assert.equal(negotiate([2, 1], [1, 9]), 1);
  assert.equal(negotiate(DEFAULT_SUITES, [1, 2]), 1, "the default list never picks the experimental suite");
  assert.throws(() => negotiate([2], [1]), NoCommonSuite);
  assert.throws(() => negotiate([7], [7]), /unknown cipher suite/);
});

test("suite lists round-trip and reject malformed input", () => {
  assert.deepEqual(decodeSuiteList(encodeSuiteList([2, 1])), [2, 1]);
  assert.throws(() => encodeSuiteList([]));
  assert.throws(() => encodeSuiteList([1, 1]));
  assert.throws(() => decodeSuiteList(Uint8Array.from([2, 1])));
  assert.throws(() => decodeSuiteList(Uint8Array.from([2, 1, 1])));
});

test("the negotiation transcript changes if either list is altered in transit (anti-downgrade)", () => {
  const t = negotiationTranscript([2, 1], [2, 1], 2);
  assert.notDeepEqual(negotiationTranscript([1], [2, 1], 1), negotiationTranscript([2, 1], [2, 1], 1));
  assert.notDeepEqual(negotiationTranscript([2, 1], [1], 1), negotiationTranscript([2, 1], [2, 1], 1));
  assert.notDeepEqual(t, negotiationTranscript([2, 1], [2, 1], 1));
  assert.equal(t.length, 32);
});

test("suite 1 boxes are unchanged and open by default", () => {
  const k = generateKeyPair(bytes(32, 1));
  const box = seal(k.publicKey, msg);
  assert.equal(suiteOf(box), 1);
  assert.deepEqual(open(k.secretKey, box), msg);
  assert.equal(SUITE_1.encLength, 1120);
});

test("suite 2 (X-Wing): round trip when both sides opt in; refused by default", () => {
  const k = SUITE_2.generateKeyPair(bytes(32, 2));
  assert.equal(k.publicKey.length, 1216);
  const box = seal(k.publicKey, msg, { suite: 2, context: "c" });
  assert.equal(suiteOf(box), 2);
  assert.deepEqual(open(k.secretKey, box, { accept: [1, 2], context: "c" }), msg);
  assert.throws(() => open(k.secretKey, box, { context: "c" }), /suite 2 not accepted/);
  assert.throws(() => open(k.secretKey, box, { accept: [2], context: "d" }), DecryptError);
  // the suite byte is authenticated: relabelling a suite-2 box as suite 1 fails
  const relabelled = box.slice();
  relabelled[0] = 1;
  assert.throws(() => open(k.secretKey, relabelled, { accept: [1, 2], context: "c" }), DecryptError);
});

test("keys are per suite: one 32-byte seed gives different public keys under suites 1 and 2", () => {
  const seed = bytes(32, 3);
  const k1 = generateKeyPair(seed);
  const k2 = SUITE_2.generateKeyPair(seed);
  assert.notDeepEqual(k1.publicKey, k2.publicKey);
  const box = seal(k2.publicKey, msg, { suite: 2 });
  // the secret key is the seed itself, and the box names its suite, so the seed opens it under suite 2
  assert.deepEqual(open(k1.secretKey, box, { accept: [2] }), msg);
  // a suite-1 public key is not a valid suite-2 key (the layouts differ; ML-KEM's modulus check refuses it)
  assert.throws(() => seal(k1.publicKey, msg, { suite: 2 }));
  assert.throws(() => seal(k1.publicKey.subarray(0, 100), msg, { suite: 2 }));
});

test("suite 2 matches the X-Wing construction of draft-connolly-cfrg-xwing-kem-10, computed independently", () => {
  const sk = bytes(32, 4);
  // GenerateKeyPairDerand: expanded = SHAKE256(sk, 96); ML-KEM-768 keygen from expanded[0:64]; X25519 key expanded[64:96]
  const expanded = shake256(sk, { dkLen: 96 });
  const m = ml_kem768.keygen(expanded.subarray(0, 64));
  const skX = expanded.subarray(64, 96);
  const pkX = x25519.getPublicKey(skX);
  const k = SUITE_2.generateKeyPair(sk);
  assert.deepEqual(k.publicKey, new Uint8Array([...m.publicKey, ...pkX]), "public key = pk_M || pk_X");
  const { enc, sharedSecret } = SUITE_2.encapsulate(k.publicKey);
  const ctM = enc.subarray(0, 1088);
  const ctX = enc.subarray(1088);
  const ssM = ml_kem768.decapsulate(ctM, m.secretKey);
  const ssX = x25519.getSharedSecret(skX, ctX);
  const label = Uint8Array.from([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]); // "\.//^\"
  const ss = sha3_256(new Uint8Array([...ssM, ...ssX, ...ctX, ...pkX, ...label]));
  assert.deepEqual(sharedSecret, ss, "ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || label)");
  assert.deepEqual(SUITE_2.decapsulate(k.secretKey, enc), ss);
});
