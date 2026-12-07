// The card-details flow. Run after `npm run build`: node examples/card-details.mjs
// The card number below is a standard test number that belongs to no account.
import { generateKeyPair, openCardDetails, sealCardDetails } from "../dist/index.js";

// On the phone, once: make a device key and register its public key with the server.
const device = generateKeyPair();

// On the server, when the issuer returns the card: seal at once, keep only the box.
const box = sealCardDetails(device.publicKey, { pan: "4111111111111111", cvv: "123", expMonth: 9, expYear: 2029 }, { cardId: "card_demo" });
console.log(`server stores and forwards ${box.length} bytes of ciphertext`);

// Back on the phone, when the user taps "Show card details".
const card = openCardDetails(device.secretKey, box, { cardId: "card_demo" });
console.log("phone shows:", card.pan.replace(/(\d{4})(?=\d)/g, "$1 "), `${String(card.expMonth).padStart(2, "0")}/${card.expYear % 100}`, "CVV", card.cvv);
