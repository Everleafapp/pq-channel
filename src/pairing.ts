/**
 * Device pairing (for example a phone app and a desktop app) over a QR code or a short typed code.
 *
 *   1. The initiator (desktop) makes an offer: a fresh hybrid key pair and a random 16-byte session id. The offer is
 *      shown as a QR code, or posted to a relay under a short code (the first 40 bits of the session id, typed as
 *      XXXX-XXXX).
 *   2. The responder (phone) reads the offer, encapsulates to the offer key, and sends back an answer with its own
 *      device public key (for later sealed boxes such as card details) and a key-confirmation tag.
 *   3. Both sides derive the same session keys and the same 6-digit check number (SAS). The user compares the two
 *      numbers on screen. Only then is the pairing accepted.
 *
 * The QR code proves the offer key to the phone. The answer comes back over the network, so the check number is
 * what stops a relay in the middle: an attacker who swaps the answer gets a different number (a 1 in a million
 * guess). With a typed code, the check number covers both directions.
 *
 * Everything that was sent goes into the transcript hash that all keys are derived from.
 */
import { expand, extract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concat, equalBytes, fromUtf8, lp, u64be, utf8, wipe } from "./bytes.js";
import { decapsulate, encapsulate, generateKeyPair, splitPublicKey, type KeyPair } from "./kem.js";
import { randomBytes } from "./random.js";
import { Session } from "./session.js";
import { ENC_LENGTH, KIND, PUBLIC_KEY_LENGTH, SUITE, VERSION } from "./suite.js";

export const OFFER_TTL_SECONDS = 300;
const SESSION_ID_LENGTH = 16;
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export interface PairingOffer {
  sessionId: Uint8Array;
  publicKey: Uint8Array;
  createdAt: number;
  /** A short label the other side shows, e.g. "Desktop". At most 32 bytes. */
  label: string;
}

export interface PendingOffer {
  offer: PairingOffer;
  /** The offer as bytes: put `armor("everleaf-pair", bytes)` in the QR code. */
  bytes: Uint8Array;
  /** The short code for typed pairing (only meaningful with a relay that looks offers up by code). */
  code: string;
  /** Keep this on the initiator until the answer comes back; then drop it. */
  keyPair: KeyPair;
}

export interface PairingResult {
  session: Session;
  /** Six digits both screens must show. */
  sas: string;
  /** The other device's long-term hybrid public key (for sealed boxes to it later). Trust it only after the SAS matched. */
  peerPublicKey: Uint8Array;
  sessionId: Uint8Array;
}

const nowSec = () => Math.floor(Date.now() / 1000);

/** Crockford base32 of the first 40 bits of the session id, as XXXX-XXXX. */
export function codeFor(sessionId: Uint8Array): string {
  let v = 0n;
  for (let i = 0; i < 5; i++) v = (v << 8n) | BigInt(sessionId[i]);
  let s = "";
  for (let i = 0; i < 8; i++) {
    s = CROCKFORD[Number(v & 31n)] + s;
    v >>= 5n;
  }
  return `${s.slice(0, 4)}-${s.slice(4)}`;
}

/** Normalise a typed code (case, O→0, I/L→1, dashes and spaces). Returns null if it can't be a code. */
export function normalizeCode(typed: string): string | null {
  const s = typed.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (!/^[0-9A-HJKMNP-TV-Z]{8}$/.test(s)) return null;
  return `${s.slice(0, 4)}-${s.slice(4)}`;
}

function encodeOffer(o: PairingOffer): Uint8Array {
  const label = utf8(o.label);
  if (label.length > 32) throw new Error("label must be at most 32 bytes");
  return concat(new Uint8Array([VERSION, KIND.pairOffer]), o.sessionId, u64be(o.createdAt), new Uint8Array([label.length]), label, o.publicKey);
}

export function decodeOffer(bytes: Uint8Array): PairingOffer {
  const min = 2 + SESSION_ID_LENGTH + 8 + 1 + PUBLIC_KEY_LENGTH;
  if (bytes.length < min || bytes[0] !== VERSION || bytes[1] !== KIND.pairOffer) throw new Error("not a pairing offer");
  let o = 2;
  const sessionId = bytes.slice(o, (o += SESSION_ID_LENGTH));
  const createdAt = Number(new DataView(bytes.buffer, bytes.byteOffset + o, 8).getBigUint64(0));
  o += 8;
  const n = bytes[o++];
  if (bytes.length !== min + n) throw new Error("not a pairing offer (length)");
  const label = fromUtf8(bytes.subarray(o, (o += n)));
  const publicKey = bytes.slice(o);
  splitPublicKey(publicKey);
  return { sessionId, publicKey, createdAt, label };
}

/** Step 1, on the initiator. */
export function createOffer(label: string, o: { now?: number; seed?: Uint8Array; sessionId?: Uint8Array } = {}): PendingOffer {
  const keyPair = generateKeyPair(o.seed);
  const offer: PairingOffer = { sessionId: o.sessionId ?? randomBytes(SESSION_ID_LENGTH), publicKey: keyPair.publicKey, createdAt: o.now ?? nowSec(), label };
  if (offer.sessionId.length !== SESSION_ID_LENGTH) throw new Error("session id must be 16 bytes");
  return { offer, bytes: encodeOffer(offer), code: codeFor(offer.sessionId), keyPair };
}

interface Derived {
  i2r: Uint8Array;
  r2i: Uint8Array;
  confirm: Uint8Array;
  sas: string;
}

function derive(sharedSecret: Uint8Array, transcript: Uint8Array): Derived {
  const prk = extract(sha256, sharedSecret, utf8(`${SUITE} pairing`));
  const okm = expand(sha256, prk, concat(utf8("pairing keys"), transcript), 32 * 3 + 8);
  const i2r = okm.slice(0, 32);
  const r2i = okm.slice(32, 64);
  const confirm = okm.slice(64, 96);
  // 6 digits from 64 bits: the modulo bias is below 2^-44.
  const sasNum = new DataView(okm.buffer, okm.byteOffset + 96, 8).getBigUint64(0) % 1_000_000n;
  wipe(prk, okm);
  return { i2r, r2i, confirm, sas: sasNum.toString().padStart(6, "0") };
}

function transcriptOf(offerBytes: Uint8Array, responderPublicKey: Uint8Array, enc: Uint8Array, responderLabel: string): Uint8Array {
  return sha256(concat(utf8("pairing transcript"), lp(offerBytes), lp(responderPublicKey), lp(enc), lp(utf8(responderLabel))));
}

export interface AnswerResult extends PairingResult {
  /** Send these bytes back to the initiator (`armor("everleaf-answer", bytes)`). */
  answer: Uint8Array;
}

/**
 * Step 2, on the responder. `deviceKeyPair` is this device's long-term key pair (its public key goes to the
 * initiator); `expectCode` is the code the user typed, if the offer came from a relay.
 */
export function answerOffer(
  offerBytes: Uint8Array,
  deviceKeyPair: KeyPair,
  o: { label?: string; now?: number; expectCode?: string; randomness?: Uint8Array } = {},
): AnswerResult {
  const offer = decodeOffer(offerBytes);
  const now = o.now ?? nowSec();
  if (now > offer.createdAt + OFFER_TTL_SECONDS) throw new Error("pairing offer has expired; make a new one");
  if (offer.createdAt > now + 60) throw new Error("pairing offer is from the future; check the clocks");
  if (o.expectCode !== undefined) {
    const want = normalizeCode(o.expectCode);
    if (!want || want !== codeFor(offer.sessionId)) throw new Error("this offer does not match the typed code");
  }
  const label = o.label ?? "";
  if (utf8(label).length > 32) throw new Error("label must be at most 32 bytes");
  const { enc, sharedSecret } = encapsulate(offer.publicKey, o.randomness);
  const t = transcriptOf(offerBytes, deviceKeyPair.publicKey, enc, label);
  const d = derive(sharedSecret, t);
  const tag = hmac(sha256, d.confirm, concat(utf8("responder confirms"), t));
  const labelBytes = utf8(label);
  const answer = concat(new Uint8Array([VERSION, KIND.pairAnswer]), offer.sessionId, enc, deviceKeyPair.publicKey, tag, new Uint8Array([labelBytes.length]), labelBytes);
  const session = new Session(d.r2i, d.i2r, offer.sessionId);
  wipe(sharedSecret, d.i2r, d.r2i, d.confirm);
  return { answer, session, sas: d.sas, peerPublicKey: offer.publicKey, sessionId: offer.sessionId };
}

/** Step 3, on the initiator. Throws if the answer doesn't belong to this offer or was changed on the way. */
export function acceptAnswer(pending: PendingOffer, answerBytes: Uint8Array, o: { now?: number } = {}): PairingResult & { peerLabel: string } {
  const head = 2 + SESSION_ID_LENGTH + ENC_LENGTH + PUBLIC_KEY_LENGTH + 32 + 1;
  if (answerBytes.length < head || answerBytes[0] !== VERSION || answerBytes[1] !== KIND.pairAnswer) throw new Error("not a pairing answer");
  if ((o.now ?? nowSec()) > pending.offer.createdAt + OFFER_TTL_SECONDS) throw new Error("pairing offer has expired; make a new one");
  let p = 2;
  const sessionId = answerBytes.subarray(p, (p += SESSION_ID_LENGTH));
  if (!equalBytes(sessionId, pending.offer.sessionId)) throw new Error("answer is for another pairing session");
  const enc = answerBytes.subarray(p, (p += ENC_LENGTH));
  const peerPublicKey = answerBytes.slice(p, (p += PUBLIC_KEY_LENGTH));
  splitPublicKey(peerPublicKey);
  const tag = answerBytes.subarray(p, (p += 32));
  const n = answerBytes[p++];
  if (answerBytes.length !== head + n) throw new Error("not a pairing answer (length)");
  const peerLabel = fromUtf8(answerBytes.subarray(p, p + n));
  const sharedSecret = decapsulate(pending.keyPair.secretKey, enc);
  const t = transcriptOf(pending.bytes, peerPublicKey, enc, peerLabel);
  const d = derive(sharedSecret, t);
  const want = hmac(sha256, d.confirm, concat(utf8("responder confirms"), t));
  wipe(sharedSecret, d.confirm);
  if (!equalBytes(tag, want)) {
    wipe(d.i2r, d.r2i);
    throw new Error("pairing answer failed key confirmation");
  }
  const session = new Session(d.i2r, d.r2i, pending.offer.sessionId);
  wipe(d.i2r, d.r2i);
  return { session, sas: d.sas, peerPublicKey, sessionId: pending.offer.sessionId.slice(), peerLabel };
}
