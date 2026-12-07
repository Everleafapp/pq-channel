import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair } from "../src/kem.js";
import { luhnValid, openCardDetails, sealCardDetails, type CardDetails } from "../src/card.js";
import { DecryptError } from "../src/aead.js";
import { flip } from "./helpers.js";

// Test card numbers (they pass the Luhn check and belong to no account).
const card: CardDetails = { pan: "4111111111111111", cvv: "123", expMonth: 9, expYear: 2029, name: "A LEAF" };
const device = generateKeyPair();
const now = 1_800_000_000;

test("Luhn check", () => {
  assert.ok(luhnValid("4111111111111111"));
  assert.ok(luhnValid("5555555555554444"));
  assert.ok(!luhnValid("4111111111111112"));
  assert.ok(!luhnValid("41111"));
  assert.ok(!luhnValid("4111 1111 1111 1111"));
});

test("card details round trip on the device", () => {
  const box = sealCardDetails(device.publicKey, card, { cardId: "c_1", now });
  assert.deepEqual(openCardDetails(device.secretKey, box, { cardId: "c_1", now: now + 5 }), card);
});

test("CVV and name length don't change the box size", () => {
  const a = sealCardDetails(device.publicKey, { pan: "4111111111111111", cvv: "123", expMonth: 1, expYear: 2030 }, { cardId: "c", now });
  const b = sealCardDetails(device.publicKey, { pan: "378282246310005", cvv: "1234", expMonth: 12, expYear: 2030, name: "LONGER NAME HERE" }, { cardId: "c", now });
  assert.equal(a.length, b.length);
});

test("another device, another card id, an expired box or a changed byte all fail", () => {
  const box = sealCardDetails(device.publicKey, card, { cardId: "c_1", now });
  assert.throws(() => openCardDetails(generateKeyPair().secretKey, box, { cardId: "c_1", now }), DecryptError);
  assert.throws(() => openCardDetails(device.secretKey, box, { cardId: "c_2", now }), DecryptError);
  assert.throws(() => openCardDetails(device.secretKey, box, { cardId: "c_1", now: now + 601 }), /expired/);
  assert.throws(() => openCardDetails(device.secretKey, flip(box, box.length - 3), { cardId: "c_1", now }), DecryptError);
});

test("invalid card input is refused before sealing", () => {
  assert.throws(() => sealCardDetails(device.publicKey, { ...card, pan: "4111111111111112" }, { cardId: "c" }), /Luhn/);
  assert.throws(() => sealCardDetails(device.publicKey, { ...card, cvv: "12" }, { cardId: "c" }), /cvv/);
  assert.throws(() => sealCardDetails(device.publicKey, { ...card, expMonth: 13 }, { cardId: "c" }), /expMonth/);
  assert.throws(() => sealCardDetails(device.publicKey, card, { cardId: "" }), /cardId/);
});
