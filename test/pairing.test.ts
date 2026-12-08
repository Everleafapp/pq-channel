import { test } from "node:test";
import assert from "node:assert/strict";
import { acceptAnswer, answerOffer, codeFor, createOffer, decodeOffer, normalizeCode } from "../src/pairing.js";
import { generateKeyPair } from "../src/kem.js";
import { armor, dearmor } from "../src/armor.js";
import { equalBytes, fromUtf8, utf8 } from "../src/bytes.js";
import { DecryptError } from "../src/aead.js";
import { flip } from "./helpers.js";

const now = 1_800_000_000;

test("QR pairing: both sides agree on the check number and can talk", () => {
  const desktop = createOffer("Desktop", { now });
  const qr = armor("everleaf-pair", desktop.bytes);
  assert.ok(qr.length < 2000, "fits in one QR code");
  const phoneKey = generateKeyPair();
  const phone = answerOffer(dearmor("everleaf-pair", qr), phoneKey, { label: "Phone", now: now + 10 });
  const d = acceptAnswer(desktop, phone.answer, { now: now + 12 });
  assert.match(phone.sas, /^\d{6}$/);
  assert.equal(d.sas, phone.sas);
  assert.equal(d.peerLabel, "Phone");
  assert.ok(equalBytes(d.peerPublicKey, phoneKey.publicKey));
  assert.ok(equalBytes(phone.peerPublicKey, desktop.offer.publicKey));
  const f1 = d.session.encrypt(utf8("hello phone"));
  assert.equal(fromUtf8(phone.session.decrypt(f1)), "hello phone");
  const f2 = phone.session.encrypt(utf8("hello desktop"));
  assert.equal(fromUtf8(d.session.decrypt(f2)), "hello desktop");
});

test("typed code: normalises and must match the offer", () => {
  const desktop = createOffer("Desktop", { now });
  assert.match(desktop.code, /^[0-9A-Z]{4}-[0-9A-Z]{4}$/);
  assert.equal(normalizeCode(desktop.code.toLowerCase().replace("-", " ")), desktop.code);
  assert.equal(normalizeCode("abc"), null);
  const ok = answerOffer(desktop.bytes, generateKeyPair(), { now, expectCode: desktop.code });
  assert.equal(acceptAnswer(desktop, ok.answer, { now }).sas, ok.sas);
  const other = createOffer("Other", { now });
  assert.throws(() => answerOffer(other.bytes, generateKeyPair(), { now, expectCode: desktop.code }), /typed code/);
  assert.equal(codeFor(new Uint8Array(16)), "0000-0000");
});

test("a relay that swaps the answer is caught by the check number", () => {
  const desktop = createOffer("Desktop", { now });
  const real = answerOffer(desktop.bytes, generateKeyPair(), { now });
  const attacker = answerOffer(desktop.bytes, generateKeyPair(), { now });
  const d = acceptAnswer(desktop, attacker.answer, { now });
  // The desktop pairs with the attacker; the user sees a different number than the real phone shows.
  assert.notEqual(d.sas, real.sas);
});

test("a relay that swaps the offer is caught by the check number (typed-code mode)", () => {
  const desktop = createOffer("Desktop", { now });
  // Attacker makes its own offer with the same session id, so the typed code still matches.
  const fake = createOffer("Desktop", { now, sessionId: desktop.offer.sessionId });
  const phone = answerOffer(fake.bytes, generateKeyPair(), { now, expectCode: desktop.code });
  // The attacker can't produce an answer the real desktop accepts with the same SAS:
  const relayed = answerOffer(desktop.bytes, generateKeyPair(), { now });
  const d = acceptAnswer(desktop, relayed.answer, { now });
  assert.notEqual(d.sas, phone.sas);
});

test("a changed answer, an answer for another offer, or an expired offer is refused", () => {
  const desktop = createOffer("Desktop", { now });
  const phone = answerOffer(desktop.bytes, generateKeyPair(), { now });
  for (const i of [5, 30, 18 + 1120 + 10, phone.answer.length - 40]) {
    assert.throws(() => acceptAnswer(desktop, flip(phone.answer, i), { now }), /confirmation|another pairing/, `byte ${i}`);
  }
  const other = createOffer("Desktop", { now });
  assert.throws(() => acceptAnswer(other, phone.answer, { now }), /another pairing/);
  assert.throws(() => answerOffer(desktop.bytes, generateKeyPair(), { now: now + 301 }), /expired/);
  assert.throws(() => acceptAnswer(desktop, phone.answer, { now: now + 301 }), /expired/);
  assert.throws(() => answerOffer(desktop.bytes, generateKeyPair(), { now: now - 120 }), /future/);
});

test("offer encoding round trip and label limit", () => {
  const o = createOffer("Desk", { now });
  const back = decodeOffer(o.bytes);
  assert.equal(back.label, "Desk");
  assert.equal(back.createdAt, now);
  assert.ok(equalBytes(back.publicKey, o.offer.publicKey));
  assert.throws(() => createOffer("x".repeat(33)), /32 bytes/);
  assert.throws(() => decodeOffer(o.bytes.subarray(0, 100)), /not a pairing offer/);
});

test("session frames: replay, reflection, reordering and tampering fail", () => {
  const desktop = createOffer("D", { now });
  const phone = answerOffer(desktop.bytes, generateKeyPair(), { now });
  const d = acceptAnswer(desktop, phone.answer, { now });
  const f0 = d.session.encrypt(utf8("0"));
  const f1 = d.session.encrypt(utf8("1"));
  assert.equal(fromUtf8(phone.session.decrypt(f1)), "1"); // gaps are allowed
  assert.throws(() => phone.session.decrypt(f0), /out-of-order/); // older frame
  assert.throws(() => phone.session.decrypt(f1), /replayed/);
  assert.throws(() => d.session.decrypt(d.session.encrypt(utf8("me"))), DecryptError); // reflected to sender
  assert.throws(() => phone.session.decrypt(flip(d.session.encrypt(utf8("x")), 12)), DecryptError);
});

test("a label that starts with U+FEFF survives pairing (found by differential fuzzing against the Rust crate)", () => {
  const desktop = createOffer("﻿Desk", { now });
  assert.equal(decodeOffer(desktop.bytes).label, "﻿Desk");
  const phone = answerOffer(desktop.bytes, generateKeyPair(), { label: "﻿Phone", now });
  const d = acceptAnswer(desktop, phone.answer, { now });
  assert.equal(d.sas, phone.sas);
  assert.equal(d.peerLabel, "﻿Phone");
});
