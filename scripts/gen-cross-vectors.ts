/**
 * Writes test/vectors/cross-ts.json: deterministic vectors made by this TypeScript package for every message type
 * (both KEM suites, sealed boxes, signed boxes, card boxes, notes, pairing and session frames, armor), for the Rust
 * crate in rust/ to check byte for byte. The Rust crate writes the same layout to rust/tests/vectors/cross-rust.json,
 * which test/cross.test.ts checks here. Run: npm run vectors:cross
 */
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { armor } from "../src/armor.js";
import { bytesToHex, concat, lp, utf8 } from "../src/bytes.js";
import { fingerprint } from "../src/kem.js";
import { acceptAnswer, answerOffer, createOffer } from "../src/pairing.js";
import { seal } from "../src/seal.js";
import { KIND } from "../src/suite.js";
import { SUITES, negotiationTranscript, type SuiteId } from "../src/suites.js";
import { generateSigningKeyPair } from "../src/sign.js";

/** Deterministic test bytes: b[j] = (j * a + c) mod 256. */
const pat = (n: number, a: number, c: number) => new Uint8Array(n).map((_, j) => (j * a + c) & 255);
const hex = bytesToHex;

const kem = [];
const seals = [];
for (const suite of [1, 2] as SuiteId[]) {
  for (let i = 0; i < 2; i++) {
    const s = SUITES[suite];
    const seed = pat(32, 5 + i, 3 * suite + i);
    const randomness = pat(64, 11 + i, 7 * suite + i);
    const kp = s.generateKeyPair(seed);
    const e = s.encapsulate(kp.publicKey, randomness);
    kem.push({ suite, seed: hex(seed), publicKey: hex(kp.publicKey), randomness: hex(randomness), enc: hex(e.enc), sharedSecret: hex(e.sharedSecret) });
    const message = utf8(`seal ${suite}/${i} ü ✓`);
    const context = i ? utf8(`ctx:${suite}`) : new Uint8Array(0);
    const aad = i ? pat(5, 1, 1) : new Uint8Array(0);
    const padBlock = i ? 32 : 0;
    const box = seal(kp.publicKey, message, { suite, context, aad, padBlock: padBlock || undefined, randomness });
    seals.push({ suite, seed: hex(seed), randomness: hex(randomness), kind: KIND.seal, context: hex(context), aad: hex(aad), padBlock, message: hex(message), box: hex(box) });
  }
}

// Signed box: the signature uses fixed ML-DSA randomness (FIPS 204 `rnd`) so the bytes are reproducible.
const DSA_CONTEXT = utf8("everleaf/pq-channel/v1");
const signed = [];
for (const suite of [1, 2] as SuiteId[]) {
  const recipient = SUITES[suite].generateKeyPair(pat(32, 9, suite));
  const signSeed = pat(32, 3, 40 + suite);
  const signer = generateSigningKeyPair(signSeed);
  const rnd = pat(32, 17, suite);
  const randomness = pat(64, 19, suite);
  const context = utf8(`signed:${suite}`);
  const message = utf8("signed hello");
  const payload = concat(utf8("signed-seal"), fingerprint(recipient.publicKey), lp(context), message);
  const sig = ml_dsa65.sign(payload, signer.secretKey, { context: DSA_CONTEXT, extraEntropy: rnd });
  const box = seal(recipient.publicKey, concat(sig, message), { suite, context, kind: KIND.signedSeal, randomness });
  signed.push({ suite, recipientSeed: hex(pat(32, 9, suite)), signSeed: hex(signSeed), signPublicKey: hex(signer.publicKey), rnd: hex(rnd), randomness: hex(randomness), context: hex(context), message: hex(message), box: hex(box) });
}

// Card box (same body and options as card.ts, with fixed randomness).
const cards = [];
for (const [i, c] of [
  { pan: "4111111111111111", cvv: "123", expMonth: 9, expYear: 2031, name: "Ada \"Q\" Lovelace\n" },
  { pan: "5555555555554444", cvv: "9876", expMonth: 12, expYear: 2029 },
].entries()) {
  const seed = pat(32, 13, i);
  const kp = SUITES[1].generateKeyPair(seed);
  const randomness = pat(64, 23, i);
  const cardId = `card-${i}-ö`;
  const notAfter = 1_900_000_000 + i;
  const body = { v: 1, pan: c.pan, cvv: c.cvv, expMonth: c.expMonth, expYear: c.expYear, ...(c.name ? { name: c.name } : {}), notAfter };
  const box = seal(kp.publicKey, utf8(JSON.stringify(body)), { kind: KIND.card, context: `card:${cardId}`, padBlock: 128, randomness });
  cards.push({ seed: hex(seed), randomness: hex(randomness), cardId, now: notAfter - 10, notAfter, card: c, box: hex(box) });
}

// Payment notes (keys in the order memo, invoice, amount, asset), one plain and one signed.
const notes = [];
{
  const seed = pat(32, 29, 1);
  const kp = SUITES[1].generateKeyPair(seed);
  const note = { memo: "lunch 🍜 \u0001", invoice: "https://example.com/i/42", amount: "12.50", asset: "USDC" };
  const randomness = pat(64, 31, 1);
  const binding = "solana:invoice-42";
  const box = seal(kp.publicKey, utf8(JSON.stringify({ v: 1, ...note })), { kind: KIND.note, context: `note:${binding}`, padBlock: 64, randomness });
  notes.push({ seed: hex(seed), randomness: hex(randomness), binding, note, box: hex(box) });

  const signSeed = pat(32, 37, 2);
  const signer = generateSigningKeyPair(signSeed);
  const rnd = pat(32, 41, 2);
  const randomness2 = pat(64, 43, 2);
  const note2 = { memo: "signed note" };
  const body = utf8(JSON.stringify({ v: 1, ...note2 }));
  const context = utf8(`note:${binding}`);
  const sig = ml_dsa65.sign(concat(utf8("signed-seal"), fingerprint(kp.publicKey), lp(context), body), signer.secretKey, { context: DSA_CONTEXT, extraEntropy: rnd });
  const box2 = seal(kp.publicKey, concat(sig, body), { kind: KIND.signedSeal, context, padBlock: 64, randomness: randomness2 });
  notes.push({ seed: hex(seed), randomness: hex(randomness2), binding, note: note2, signSeed: hex(signSeed), signPublicKey: hex(signer.publicKey), rnd: hex(rnd), box: hex(box2) });
}

// Pairing: offer, answer, SAS, and two frames each way.
const pairing = [];
{
  const offerSeed = pat(32, 47, 1);
  const sessionId = pat(16, 53, 1);
  const createdAt = 1_800_000_000;
  const pending = createOffer("Desktop ✓", { now: createdAt, seed: offerSeed, sessionId });
  const deviceSeed = pat(32, 59, 1);
  const device = SUITES[1].generateKeyPair(deviceSeed);
  const randomness = pat(64, 61, 1);
  const now = createdAt + 30;
  const a = answerOffer(pending.bytes, device, { label: "Phone", now, randomness });
  const b = acceptAnswer(pending, a.answer, { now });
  if (a.sas !== b.sas) throw new Error("SAS mismatch");
  const frames = [];
  for (const [dir, s] of [["i2r", b.session], ["r2i", a.session], ["i2r", b.session], ["r2i", a.session]] as const) {
    const plaintext = utf8(`${dir} frame ${frames.length}`);
    frames.push({ dir, plaintext: hex(plaintext), frame: hex(s.encrypt(plaintext)) });
  }
  pairing.push({ offerSeed: hex(offerSeed), sessionId: hex(sessionId), createdAt, offerLabel: "Desktop ✓", offer: hex(pending.bytes), code: pending.code, deviceSeed: hex(deviceSeed), answerLabel: "Phone", randomness: hex(randomness), now, answer: hex(a.answer), sas: a.sas, frames });
}

const armors = [];
for (const [label, n] of [["everleaf-pk", 0], ["everleaf-box", 1], ["everleaf-note", 2], ["everleaf-pair", 3], ["everleaf-sigpk", 4]] as const) {
  const b = pat(n * 7 + 1, 3, n);
  armors.push({ label, bytes: hex(b), text: armor(label, b) });
}

const fingerprints = kem.filter((k) => k.suite === 1).map((k) => ({ publicKey: k.publicKey, fingerprint: hex(fingerprint(Uint8Array.from(Buffer.from(k.publicKey, "hex")))) }));

const negotiation = [
  { initiator: [2, 1], responder: [1, 2], chosen: 2 },
  { initiator: [1], responder: [2, 1], chosen: 1 },
].map((n) => ({ ...n, transcript: hex(negotiationTranscript(n.initiator, n.responder, n.chosen)) }));

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "test", "vectors", "cross-ts.json");
const doc = {
  generator: "typescript",
  note: "Generated by scripts/gen-cross-vectors.ts. Inputs are fixed byte patterns, never real keys. Suite-1 randomness = X25519 secret || ML-KEM message; suite-2 randomness = ML-KEM message || X25519 secret.",
  kem,
  seal: seals,
  signedSeal: signed,
  card: cards,
  notes,
  pairing,
  armor: armors,
  fingerprint: fingerprints,
  negotiation,
};
writeFileSync(out, JSON.stringify(doc, null, 1) + "\n");
console.log(`wrote ${out}`);
