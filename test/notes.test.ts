import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair } from "../src/kem.js";
import { generateSigningKeyPair } from "../src/sign.js";
import { openNote, sealNote } from "../src/notes.js";
import { DecryptError } from "../src/aead.js";

const to = generateKeyPair();
const sender = generateSigningKeyPair();
const note = { memo: "Rent for December", invoice: "https://example.com/i/1042", amount: "25.00", asset: "USDC" };

test("note round trip, bound to the payment", () => {
  const box = sealNote(to.publicKey, note, { binding: "solana:invoice-1042" });
  assert.deepEqual(openNote(to.secretKey, box, { binding: "solana:invoice-1042" }), note);
  assert.throws(() => openNote(to.secretKey, box, { binding: "solana:invoice-1043" }), DecryptError);
});

test("signed note: checks the sender, refuses an unsigned note in signed mode", () => {
  const box = sealNote(to.publicKey, note, { binding: "b", signWith: sender.secretKey });
  const from = { senderPublicKey: sender.publicKey, recipientPublicKey: to.publicKey };
  assert.deepEqual(openNote(to.secretKey, box, { binding: "b", from }), note);
  const unsigned = sealNote(to.publicKey, note, { binding: "b" });
  assert.throws(() => openNote(to.secretKey, unsigned, { binding: "b", from }), DecryptError);
  assert.throws(() => openNote(to.secretKey, box, { binding: "b" }), DecryptError);
});

test("note fields are validated", () => {
  assert.throws(() => sealNote(to.publicKey, { invoice: "http://plain.example" }, { binding: "b" }), /https/);
  assert.throws(() => sealNote(to.publicKey, { amount: "1e9" }, { binding: "b" }), /decimal/);
  assert.throws(() => sealNote(to.publicKey, { memo: "x".repeat(3000) }, { binding: "b" }), /longer/);
  assert.throws(() => sealNote(to.publicKey, { extra: 1 } as never, { binding: "b" }), /unknown/);
});
