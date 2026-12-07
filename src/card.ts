/**
 * Card details delivery. The card issuer's answer (number, CVV, expiry) is sealed to the user's device key the moment
 * it reaches the server, so the server only ever stores and forwards ciphertext, and only the device that holds the
 * secret key can show the numbers.
 *
 * The box is bound to the card id (context) and carries a `notAfter` time, so an old box can't be replayed later or
 * shown as another card. Plaintext is padded to 128 bytes so the length doesn't give away the name length or CVV size.
 */
import { DecryptError } from "./aead.js";
import { fromUtf8, utf8 } from "./bytes.js";
import { open, seal } from "./seal.js";
import { KIND } from "./suite.js";

export interface CardDetails {
  /** Primary account number, digits only (12 to 19). */
  pan: string;
  /** 3 or 4 digits. */
  cvv: string;
  expMonth: number;
  /** Four-digit year. */
  expYear: number;
  /** Name on the card, if the issuer sets one. */
  name?: string;
}

export interface CardSealOptions {
  /** The card's id in your system. The same id must be given to open. */
  cardId: string;
  /** Unix seconds after which the box must not be opened. Default: now + 10 minutes. */
  notAfter?: number;
  /** Current time in unix seconds (tests). */
  now?: number;
}

const PAD = 128;

export function luhnValid(pan: string): boolean {
  if (!/^\d{12,19}$/.test(pan)) return false;
  let sum = 0;
  for (let i = 0; i < pan.length; i++) {
    let d = pan.charCodeAt(pan.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

export function validateCard(c: CardDetails): void {
  if (!luhnValid(c.pan)) throw new Error("card number fails the Luhn check");
  if (!/^\d{3,4}$/.test(c.cvv)) throw new Error("cvv must be 3 or 4 digits");
  if (!Number.isInteger(c.expMonth) || c.expMonth < 1 || c.expMonth > 12) throw new Error("expMonth must be 1..12");
  if (!Number.isInteger(c.expYear) || c.expYear < 2000 || c.expYear > 2099) throw new Error("expYear must be a four-digit year");
  if (c.name !== undefined && (typeof c.name !== "string" || utf8(c.name).length > 64)) throw new Error("name must be at most 64 bytes");
}

function context(cardId: string): string {
  if (!cardId || cardId.length > 128) throw new Error("cardId must be 1..128 characters");
  return `card:${cardId}`;
}

const nowSec = () => Math.floor(Date.now() / 1000);

/** Seal card details to a device public key. Returns bytes; armor them with `armor("everleaf-card", ...)`. */
export function sealCardDetails(devicePublicKey: Uint8Array, card: CardDetails, o: CardSealOptions): Uint8Array {
  validateCard(card);
  const notAfter = o.notAfter ?? (o.now ?? nowSec()) + 600;
  const body = { v: 1, pan: card.pan, cvv: card.cvv, expMonth: card.expMonth, expYear: card.expYear, ...(card.name ? { name: card.name } : {}), notAfter };
  return seal(devicePublicKey, utf8(JSON.stringify(body)), { kind: KIND.card, context: context(o.cardId), padBlock: PAD });
}

/** Open a card-details box on the device. Throws DecryptError if it isn't for this device and card, or has expired. */
export function openCardDetails(deviceSecretKey: Uint8Array, box: Uint8Array, o: Omit<CardSealOptions, "notAfter">): CardDetails {
  const pt = open(deviceSecretKey, box, { kind: KIND.card, context: context(o.cardId), padBlock: PAD });
  let j: { v?: number; pan?: string; cvv?: string; expMonth?: number; expYear?: number; name?: string; notAfter?: number };
  try {
    j = JSON.parse(fromUtf8(pt));
  } catch {
    throw new DecryptError("card box content is not valid");
  }
  if (j.v !== 1 || typeof j.notAfter !== "number") throw new DecryptError("card box content is not valid");
  if ((o.now ?? nowSec()) > j.notAfter) throw new DecryptError("card box has expired; ask for a new one");
  const card: CardDetails = { pan: String(j.pan), cvv: String(j.cvv), expMonth: Number(j.expMonth), expYear: Number(j.expYear), ...(j.name ? { name: j.name } : {}) };
  validateCard(card);
  return card;
}
