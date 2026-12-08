/**
 * Cross-language vectors. cross-rust.json is made by the Rust crate in rust/ and checked here byte for byte;
 * cross-ts.json is made by this package and checked here and by the Rust tests. The Rust crate keeps copies of this
 * package's vector files, which must not drift from the originals.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { armor, dearmor, type ArmorLabel } from "../src/armor.js";
import { bytesToHex, concat, hexToBytes, lp, utf8 } from "../src/bytes.js";
import { openCardDetails } from "../src/card.js";
import { fingerprint } from "../src/kem.js";
import { openNote } from "../src/notes.js";
import { acceptAnswer, answerOffer, createOffer } from "../src/pairing.js";
import { open, seal } from "../src/seal.js";
import { openSigned, generateSigningKeyPair } from "../src/sign.js";
import { KIND } from "../src/suite.js";
import { negotiate, negotiationTranscript, SUITES, type SuiteId } from "../src/suites.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (p: string) => JSON.parse(readFileSync(join(root, p), "utf8"));
const h = hexToBytes;
const DSA_CONTEXT = utf8("everleaf/pq-channel/v1");

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function checkDoc(doc: any): number {
  let n = 0;
  for (const k of doc.kem) {
    const s = SUITES[k.suite as SuiteId];
    const kp = s.generateKeyPair(h(k.seed));
    assert.equal(bytesToHex(kp.publicKey), k.publicKey);
    const e = s.encapsulate(kp.publicKey, h(k.randomness));
    assert.equal(bytesToHex(e.enc), k.enc);
    assert.equal(bytesToHex(e.sharedSecret), k.sharedSecret);
    assert.equal(bytesToHex(s.decapsulate(kp.secretKey, e.enc)), k.sharedSecret);
    n += 4;
  }
  for (const c of doc.seal) {
    const kp = SUITES[c.suite as SuiteId].generateKeyPair(h(c.seed));
    const o = { context: h(c.context), aad: h(c.aad), padBlock: c.padBlock || undefined };
    const box = seal(kp.publicKey, h(c.message), { ...o, suite: c.suite, kind: c.kind, randomness: h(c.randomness) });
    assert.equal(bytesToHex(box), c.box);
    assert.equal(bytesToHex(open(kp.secretKey, h(c.box), { ...o, accept: [1, 2] })), c.message);
    n += 2;
  }
  for (const c of doc.signedSeal) {
    const kp = SUITES[c.suite as SuiteId].generateKeyPair(h(c.recipientSeed));
    const signer = generateSigningKeyPair(h(c.signSeed));
    assert.equal(bytesToHex(signer.publicKey), c.signPublicKey);
    const context = h(c.context);
    assert.equal(bytesToHex(openSigned(kp.secretKey, kp.publicKey, h(c.box), signer.publicKey, { context, accept: [c.suite] })), c.message);
    const payload = concat(utf8("signed-seal"), fingerprint(kp.publicKey), lp(context), h(c.message));
    const sig = ml_dsa65.sign(payload, signer.secretKey, { context: DSA_CONTEXT, extraEntropy: h(c.rnd) });
    const rebuilt = seal(kp.publicKey, concat(sig, h(c.message)), { suite: c.suite, context, kind: KIND.signedSeal, randomness: h(c.randomness) });
    assert.equal(bytesToHex(rebuilt), c.box);
    n += 3;
  }
  for (const c of doc.card) {
    const kp = SUITES[1].generateKeyPair(h(c.seed));
    const got = openCardDetails(kp.secretKey, h(c.box), { cardId: c.cardId, now: c.now });
    assert.deepEqual(got, c.card);
    const body = { v: 1, pan: c.card.pan, cvv: c.card.cvv, expMonth: c.card.expMonth, expYear: c.card.expYear, ...(c.card.name ? { name: c.card.name } : {}), notAfter: c.notAfter };
    const box = seal(kp.publicKey, utf8(JSON.stringify(body)), { kind: KIND.card, context: `card:${c.cardId}`, padBlock: 128, randomness: h(c.randomness) });
    assert.equal(bytesToHex(box), c.box);
    assert.throws(() => openCardDetails(kp.secretKey, h(c.box), { cardId: c.cardId, now: c.notAfter + 1 }), /expired/);
    n += 3;
  }
  for (const c of doc.notes) {
    const kp = SUITES[1].generateKeyPair(h(c.seed));
    const from = c.signPublicKey ? { senderPublicKey: h(c.signPublicKey), recipientPublicKey: kp.publicKey } : undefined;
    assert.deepEqual(openNote(kp.secretKey, h(c.box), { binding: c.binding, from }), c.note);
    // rebuild: key order memo, invoice, amount, asset
    const ordered = Object.fromEntries(["memo", "invoice", "amount", "asset"].filter((k) => c.note[k] !== undefined).map((k) => [k, c.note[k]]));
    const body = utf8(JSON.stringify({ v: 1, ...ordered }));
    const context = utf8(`note:${c.binding}`);
    let box: Uint8Array;
    if (c.signSeed) {
      const signer = generateSigningKeyPair(h(c.signSeed));
      const sig = ml_dsa65.sign(concat(utf8("signed-seal"), fingerprint(kp.publicKey), lp(context), body), signer.secretKey, { context: DSA_CONTEXT, extraEntropy: h(c.rnd) });
      box = seal(kp.publicKey, concat(sig, body), { kind: KIND.signedSeal, context, padBlock: 64, randomness: h(c.randomness) });
    } else {
      box = seal(kp.publicKey, body, { kind: KIND.note, context, padBlock: 64, randomness: h(c.randomness) });
    }
    assert.equal(bytesToHex(box), c.box);
    n += 2;
  }
  for (const c of doc.pairing) {
    const pending = createOffer(c.offerLabel, { now: c.createdAt, seed: h(c.offerSeed), sessionId: h(c.sessionId) });
    assert.equal(bytesToHex(pending.bytes), c.offer);
    assert.equal(pending.code, c.code);
    const device = SUITES[1].generateKeyPair(h(c.deviceSeed));
    const ao = { label: c.answerLabel, now: c.now, randomness: h(c.randomness) };
    const a = answerOffer(h(c.offer), device, ao);
    assert.equal(bytesToHex(a.answer), c.answer);
    assert.equal(a.sas, c.sas);
    const b = acceptAnswer(pending, h(c.answer), { now: c.now });
    assert.equal(b.sas, c.sas);
    assert.equal(b.peerLabel, c.answerLabel);
    const a2 = answerOffer(h(c.offer), device, ao);
    const b2 = acceptAnswer(pending, h(c.answer), { now: c.now });
    for (const f of c.frames) {
      const [enc, dec] = f.dir === "i2r" ? [b.session, a2.session] : [a.session, b2.session];
      assert.equal(bytesToHex(enc.encrypt(h(f.plaintext))), f.frame);
      assert.equal(bytesToHex(dec.decrypt(h(f.frame))), f.plaintext);
      n += 2;
    }
    n += 5;
  }
  for (const c of doc.armor) {
    assert.equal(armor(c.label as ArmorLabel, h(c.bytes)), c.text);
    assert.equal(bytesToHex(dearmor(c.label as ArmorLabel, ` ${c.text}\n`)), c.bytes);
    n += 2;
  }
  for (const c of doc.fingerprint) {
    assert.equal(bytesToHex(fingerprint(h(c.publicKey))), c.fingerprint);
    n += 1;
  }
  for (const c of doc.negotiation) {
    assert.equal(negotiate(c.initiator, c.responder), c.chosen);
    assert.equal(bytesToHex(negotiationTranscript(c.initiator, c.responder, c.chosen)), c.transcript);
    n += 2;
  }
  return n;
}

test("cross vectors made by the Rust crate open and rebuild byte for byte", () => {
  const doc = read("rust/tests/vectors/cross-rust.json");
  assert.equal(doc.generator, "rust");
  assert.ok(checkDoc(doc) > 60);
});

test("cross vectors made by this package still match", () => {
  const doc = read("test/vectors/cross-ts.json");
  assert.equal(doc.generator, "typescript");
  assert.ok(checkDoc(doc) > 60);
});

test("the Rust crate's copies of the vector files match the originals", () => {
  for (const f of ["hybrid-v1.json", "ml-kem-768.json", "ml-dsa-65.json", "cross-ts.json"]) {
    assert.equal(readFileSync(join(root, "rust/tests/vectors", f), "utf8"), readFileSync(join(root, "test/vectors", f), "utf8"), f);
  }
});
