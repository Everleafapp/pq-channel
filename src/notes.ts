/**
 * Encrypted payment notes: a memo or invoice link that travels with a payment (in a memo field, a URL, or our
 * backend) but can only be read by the receiver's device key.
 *
 * A note is bound to a `binding` string, normally `<chain>:<payment reference>` (for example the invoice id or the
 * receiving address and amount), so a note can't be lifted and shown next to a different payment. It can also be
 * signed by the sender with ML-DSA-65. Notes are padded to 64 bytes.
 */
import { DecryptError } from "./aead.js";
import { fromUtf8, utf8 } from "./bytes.js";
import { open, seal } from "./seal.js";
import { openSigned, sealSigned } from "./sign.js";
import { KIND } from "./suite.js";

export interface PaymentNote {
  memo?: string;
  /** An https:// link, e.g. an invoice. */
  invoice?: string;
  /** Amount as a decimal string and its asset, for display only (the chain is the source of truth). */
  amount?: string;
  asset?: string;
}

export interface NoteOptions {
  /** What the note belongs to, e.g. "solana:invoice-1042" or "base:0xabc...:25.00". Must match on open. */
  binding: string;
  /** Sender's ML-DSA-65 secret key to sign the note (optional). */
  signWith?: Uint8Array;
}

const PAD = 64;
const MAX = 2048;

function check(n: PaymentNote): void {
  for (const k of Object.keys(n)) if (!["memo", "invoice", "amount", "asset"].includes(k)) throw new Error(`unknown note field: ${k}`);
  if (n.invoice !== undefined && !/^https:\/\/[^\s]+$/.test(n.invoice)) throw new Error("invoice must be an https:// link");
  if (n.amount !== undefined && !/^\d+(\.\d+)?$/.test(n.amount)) throw new Error("amount must be a decimal string");
  if (n.asset !== undefined && !/^[A-Za-z0-9.$-]{1,16}$/.test(n.asset)) throw new Error("asset must be a short ticker");
}

function encode(n: PaymentNote): Uint8Array {
  check(n);
  const b = utf8(JSON.stringify({ v: 1, ...n }));
  if (b.length > MAX) throw new Error(`note is longer than ${MAX} bytes`);
  return b;
}

function decode(b: Uint8Array): PaymentNote {
  try {
    const j = JSON.parse(fromUtf8(b));
    if (j.v !== 1) throw new Error("version");
    delete j.v;
    check(j);
    return j as PaymentNote;
  } catch {
    throw new DecryptError("note content is not valid");
  }
}

const ctx = (binding: string) => {
  if (!binding || binding.length > 256) throw new Error("binding must be 1..256 characters");
  return `note:${binding}`;
};

export function sealNote(recipientPublicKey: Uint8Array, note: PaymentNote, o: NoteOptions): Uint8Array {
  const body = encode(note);
  if (o.signWith) return sealSigned(recipientPublicKey, body, o.signWith, { context: ctx(o.binding), padBlock: PAD });
  return seal(recipientPublicKey, body, { kind: KIND.note, context: ctx(o.binding), padBlock: PAD });
}

export interface OpenNoteOptions {
  binding: string;
  /** If set, the note must be signed by this ML-DSA-65 key (and the recipient's public key is needed). */
  from?: { senderPublicKey: Uint8Array; recipientPublicKey: Uint8Array };
}

export function openNote(recipientSecretKey: Uint8Array, box: Uint8Array, o: OpenNoteOptions): PaymentNote {
  if (o.from) return decode(openSigned(recipientSecretKey, o.from.recipientPublicKey, box, o.from.senderPublicKey, { context: ctx(o.binding), padBlock: PAD }));
  return decode(open(recipientSecretKey, box, { kind: KIND.note, context: ctx(o.binding), padBlock: PAD }));
}
