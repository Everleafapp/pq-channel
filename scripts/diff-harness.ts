/**
 * Differential-testing harness: reads one JSON request per line on stdin, runs it with this TypeScript package and
 * writes one JSON answer per line. The Rust crate's `examples/diff_fuzz.rs` drives it with random inputs and
 * compares every answer with its own. Byte strings are hex. An error answer is {"ok": false, "err": message}.
 *
 * Build: npm run build:test (or npm test); run: node build/scripts/diff-harness.js
 */
import { createInterface } from "node:readline";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { dearmor, armor, type ArmorLabel } from "../src/armor.js";
import { bytesToHex as hex, concat, fromBase64Url, hexToBytes as h, lp, toBase64Url, utf8 } from "../src/bytes.js";
import { openCardDetails, validateCard } from "../src/card.js";
import { fingerprint } from "../src/kem.js";
import { openNote, sealNote } from "../src/notes.js";
import { pad, unpad } from "../src/pad.js";
import { acceptAnswer, answerOffer, createOffer, decodeOffer, normalizeCode, type PendingOffer } from "../src/pairing.js";
import { open, seal } from "../src/seal.js";
import { Session } from "../src/session.js";
import { KIND } from "../src/suite.js";
import { generateSigningKeyPair, verify } from "../src/sign.js";
import { decodeSuiteList, negotiate, negotiationTranscript, SUITES, type SuiteId } from "../src/suites.js";

const DSA_CONTEXT = utf8("everleaf/pq-channel/v1");
const sessions = new Map<number, Session>();
const pendings = new Map<number, PendingOffer>();
let nextId = 1;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Req = Record<string, any>;

function run(r: Req): Record<string, unknown> {
  switch (r.op) {
    case "kem": {
      const s = SUITES[r.suite as SuiteId];
      const kp = s.generateKeyPair(h(r.seed));
      const e = s.encapsulate(h(r.pk ?? hex(kp.publicKey)), h(r.randomness));
      return { pk: hex(kp.publicKey), enc: hex(e.enc), ss: hex(e.sharedSecret) };
    }
    case "decap": {
      const s = SUITES[r.suite as SuiteId];
      return { ss: hex(s.decapsulate(h(r.seed), h(r.enc))) };
    }
    case "seal": {
      const pk = r.pk ? h(r.pk) : SUITES[r.suite as SuiteId].generateKeyPair(h(r.seed)).publicKey;
      const box = seal(pk, h(r.msg), { suite: r.suite, kind: r.kind, context: h(r.context), aad: h(r.aad), padBlock: r.padBlock || undefined, randomness: h(r.randomness) });
      return { box: hex(box) };
    }
    case "open": {
      const pt = open(h(r.seed), h(r.box), { kind: r.kind, context: h(r.context), aad: h(r.aad), padBlock: r.padBlock || undefined, accept: r.accept });
      return { pt: hex(pt) };
    }
    case "b64enc":
      return { s: toBase64Url(h(r.bytes)) };
    case "b64dec":
      return { bytes: hex(fromBase64Url(r.s)) };
    case "armor":
      return { s: armor(r.label as ArmorLabel, h(r.bytes)) };
    case "dearmor":
      return { bytes: hex(dearmor(r.label as ArmorLabel, r.text)) };
    case "pad":
      return { out: hex(pad(h(r.msg), r.block)) };
    case "unpad":
      return { out: hex(unpad(h(r.bytes))) };
    case "suitelist":
      return { ids: decodeSuiteList(h(r.bytes)) };
    case "negotiate": {
      const chosen = negotiate(r.ours, r.theirs);
      return { chosen, transcript: hex(negotiationTranscript(r.ours, r.theirs, chosen)) };
    }
    case "card": {
      const kp = SUITES[1].generateKeyPair(h(r.seed));
      validateCard(r.card);
      if (!r.cardId || r.cardId.length > 128) throw new Error("cardId must be 1..128 characters");
      const body = { v: 1, pan: r.card.pan, cvv: r.card.cvv, expMonth: r.card.expMonth, expYear: r.card.expYear, ...(r.card.name ? { name: r.card.name } : {}), notAfter: r.notAfter };
      const box = seal(kp.publicKey, utf8(JSON.stringify(body)), { kind: KIND.card, context: `card:${r.cardId}`, padBlock: 128, randomness: h(r.randomness) });
      return { box: hex(box) };
    }
    case "opencard": {
      const c = openCardDetails(h(r.seed), h(r.box), { cardId: r.cardId, now: r.now });
      return { card: c };
    }
    case "note": {
      const kp = SUITES[1].generateKeyPair(h(r.seed));
      if (!r.binding || r.binding.length > 256) throw new Error("binding must be 1..256 characters");
      const ordered = Object.fromEntries(["memo", "invoice", "amount", "asset"].filter((k) => r.note[k] !== undefined && r.note[k] !== null).map((k) => [k, r.note[k]]));
      // notes.ts keeps encode() private; sealNote runs the same checks (and the 2048-byte limit), so it validates here
      sealNote(kp.publicKey, ordered, { binding: r.binding });
      const body = utf8(JSON.stringify({ v: 1, ...ordered }));
      const context = utf8(`note:${r.binding}`);
      if (r.signSeed) {
        const signer = generateSigningKeyPair(h(r.signSeed));
        const sig = ml_dsa65.sign(concat(utf8("signed-seal"), fingerprint(kp.publicKey), lp(context), body), signer.secretKey, { context: DSA_CONTEXT, extraEntropy: h(r.rnd) });
        return { box: hex(seal(kp.publicKey, concat(sig, body), { kind: KIND.signedSeal, context, padBlock: 64, randomness: h(r.randomness) })), signPk: hex(signer.publicKey) };
      }
      return { box: hex(seal(kp.publicKey, body, { kind: KIND.note, context, padBlock: 64, randomness: h(r.randomness) })) };
    }
    case "opennote": {
      const from = r.signPk ? { senderPublicKey: h(r.signPk), recipientPublicKey: SUITES[1].generateKeyPair(h(r.seed)).publicKey } : undefined;
      const n = openNote(h(r.seed), h(r.box), { binding: r.binding, from });
      return { note: n };
    }
    case "verify":
      return { valid: verify(h(r.pk), h(r.msg), h(r.sig)) };
    case "signpk":
      return { pk: hex(generateSigningKeyPair(h(r.seed)).publicKey) };
    case "code":
      return { code: normalizeCode(r.typed) };
    case "offer": {
      const p = createOffer(r.label, { now: r.now, seed: h(r.seed), sessionId: h(r.sessionId) });
      const id = nextId++;
      pendings.set(id, p);
      return { id, bytes: hex(p.bytes), code: p.code };
    }
    case "decodeoffer": {
      const o = decodeOffer(h(r.bytes));
      return { sessionId: hex(o.sessionId), createdAt: o.createdAt, label: o.label, pk: hex(o.publicKey) };
    }
    case "answer": {
      const device = SUITES[1].generateKeyPair(h(r.deviceSeed));
      const a = answerOffer(h(r.offer), device, { label: r.label, now: r.now, expectCode: r.expectCode ?? undefined, randomness: h(r.randomness) });
      const id = nextId++;
      sessions.set(id, a.session);
      return { id, answer: hex(a.answer), sas: a.sas, peerPk: hex(a.peerPublicKey) };
    }
    case "accept": {
      const p = pendings.get(r.id);
      if (!p) throw new Error("no such offer");
      const b = acceptAnswer(p, h(r.answer), { now: r.now });
      const id = nextId++;
      sessions.set(id, b.session);
      return { id, sas: b.sas, peerPk: hex(b.peerPublicKey), peerLabel: b.peerLabel };
    }
    case "session": {
      const id = nextId++;
      sessions.set(id, new Session(h(r.send), h(r.recv), h(r.sessionId)));
      return { id };
    }
    case "enc": {
      return { frame: hex(sessions.get(r.id)!.encrypt(h(r.pt))) };
    }
    case "dec": {
      return { pt: hex(sessions.get(r.id)!.decrypt(h(r.frame))) };
    }
    case "reset":
      sessions.clear();
      pendings.clear();
      return {};
    default:
      throw new Error(`unknown op ${r.op}`);
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  let out: Record<string, unknown>;
  try {
    out = { ok: true, ...run(JSON.parse(line)) };
  } catch (e) {
    out = { ok: false, err: e instanceof Error ? e.message : String(e) };
  }
  process.stdout.write(JSON.stringify(out) + "\n");
});
