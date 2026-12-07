// An encrypted payment note, signed by the sender. Run after `npm run build`: node examples/payment-note.mjs
import { armor, dearmor, generateKeyPair, generateSigningKeyPair, openNote, sealNote } from "../dist/index.js";

const shop = generateKeyPair();
const payer = generateSigningKeyPair();
const binding = "solana:invoice-1042";

const note = armor("everleaf-note", sealNote(shop.publicKey, { memo: "Table 4, two coffees", amount: "7.50", asset: "USDC" }, { binding, signWith: payer.secretKey }));
console.log("note travels as", note.length, "chars");

const read = openNote(shop.secretKey, dearmor("everleaf-note", note), {
  binding,
  from: { senderPublicKey: payer.publicKey, recipientPublicKey: shop.publicKey },
});
console.log("shop reads:", read);
