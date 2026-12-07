// Pair a "desktop" and a "phone" in one process. Run after `npm run build`: node examples/pairing.mjs
import { acceptAnswer, answerOffer, armor, createOffer, dearmor, generateKeyPair } from "../dist/index.js";

const desktop = createOffer("Desktop");
const qr = armor("everleaf-pair", desktop.bytes);
console.log(`desktop shows a QR code (${qr.length} chars) or the code ${desktop.code}`);

const phoneDeviceKey = generateKeyPair(); // kept on the phone for good
const phone = answerOffer(dearmor("everleaf-pair", qr), phoneDeviceKey, { label: "Phone" });
const d = acceptAnswer(desktop, phone.answer);

console.log("desktop check number:", d.sas);
console.log("phone check number:  ", phone.sas, d.sas === phone.sas ? "(match: accept)" : "(MISMATCH: cancel)");

const frame = d.session.encrypt(new TextEncoder().encode("paired"));
console.log("phone got:", new TextDecoder().decode(phone.session.decrypt(frame)));
