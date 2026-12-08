# pq-channel

Post-quantum encryption for the data that has to stay secret for years: card details, device pairing and payment
notes. Hybrid **X25519 + ML-KEM-768** (NIST FIPS 203) key exchange, **HKDF-SHA256** to combine the two, and
**XChaCha20-Poly1305** to encrypt. Optional **ML-DSA-65** (FIPS 204) signatures.

> **Beta, not audited.** The primitives come from the audited `@noble` libraries, but this protocol and its code are
> new and have had no independent review. Don't rely on it alone for anything you can't afford to lose.

Made by [Everleaf](https://everleaf-app.xyz). TypeScript for browsers and Node 20.19+, and a Rust crate in
[`rust/`](rust) that reads and writes the same bytes.

## Why

Someone who records encrypted traffic today can keep it and decrypt it later, once a large quantum computer can
break X25519 or RSA key exchange. That is **harvest now, decrypt later** ([docs](docs/HARVEST-NOW-DECRYPT-LATER.md)).
Card numbers, pairing keys and payment memos stay sensitive long enough for that to matter.

pq-channel adds ML-KEM-768 to every key exchange, and keeps X25519 next to it, so the secret holds while either
one holds. Nothing here is "quantum-proof": ML-KEM is believed to resist known quantum attacks, and X25519 covers
the case where ML-KEM turns out weaker than thought.

## What's in it

| Feature | Function | What it's for |
| --- | --- | --- |
| Hybrid KEM | `generateKeyPair`, `encapsulate`, `decapsulate` | the building block |
| Sealed box | `seal`, `open` | encrypt to a public key, no prior contact |
| Signed box | `sealSigned`, `openSigned` | the receiver also learns who sent it (ML-DSA-65) |
| Card details | `sealCardDetails`, `openCardDetails` | issuer → server → device, the server keeps only ciphertext |
| Payment notes | `sealNote`, `openNote` | memos and invoice links only the payee can read, bound to the payment |
| Pairing | `createOffer`, `answerOffer`, `acceptAnswer` | phone ↔ desktop over a QR code or a typed code, with a 6-digit check |
| Sessions | `Session` | two-way frames after pairing, replay and reflection safe |
| Text form | `armor`, `dearmor` | `everleaf-pk:...`, `everleaf-box:...`, URL and QR safe |

## Install

Not on npm or crates.io yet (both packages are ready to publish). From a clone:

```sh
npm ci && npm run build && npm test          # TypeScript
cd rust && cargo test                        # Rust
```

## Use

```js
import { generateKeyPair, seal, open, armor, dearmor } from "@everleaf/pq-channel";

const me = generateKeyPair();                         // secretKey: 32-byte seed, keep it safe
const box = seal(me.publicKey, new TextEncoder().encode("hello, later"), { context: "demo" });
const text = new TextDecoder().decode(open(me.secretKey, box, { context: "demo" }));
```

Card details:

```js
const device = generateKeyPair();                     // on the phone
const box = sealCardDetails(device.publicKey, card, { cardId }); // on the server, as soon as the issuer answers
const shown = openCardDetails(device.secretKey, box, { cardId }); // on the phone
```

Pairing:

```js
const pending = createOffer("Desktop");               // show armor("everleaf-pair", pending.bytes) as a QR
const phone = answerOffer(offerBytes, phoneKey, { label: "Phone" }); // send phone.answer back
const desktop = acceptAnswer(pending, phone.answer);  // both show .sas; go on only if they match
```

More in [`examples/`](examples) (run them after `npm run build`) and [docs/INTEGRATION.md](docs/INTEGRATION.md).

## Sizes

| Item | Bytes |
| --- | --- |
| Public key (X25519 + ML-KEM-768) | 1216 |
| Secret key (seed) | 32 |
| Sealed box overhead | 1138 |
| Card-details box | 1266 |
| Pairing offer (QR) | 1243 + label, about 1680 characters as text |

Every format is written down in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Cipher suites

Suite 1 (X25519 + ML-KEM-768, HKDF-SHA256 combiner) is the default and the only one used unless you ask. Suite 2
is X-Wing (draft-connolly-cfrg-xwing-kem-10, from `@noble/post-quantum` 0.7.1), experimental and opt-in on both
ends:

```ts
import { SUITE_2, seal, open, negotiate } from "@everleaf/pq-channel";
const k = SUITE_2.generateKeyPair();
const box = seal(k.publicKey, data, { suite: 2 });
open(k.secretKey, box, { accept: [1, 2] });
negotiate([2, 1], peerSuites); // first of our preferences the peer also has
```

How suites are added, the downgrade rules and the plan for a non-lattice suite: [docs/CRYPTO-AGILITY.md](docs/CRYPTO-AGILITY.md).

## Rust

[`rust/`](rust) is the `pq-channel` crate, byte-compatible with this package: both suites, sealed and signed boxes,
card boxes, notes, pairing and sessions. It is built on RustCrypto `ml-kem`, `ml-dsa`, `chacha20poly1305`, `hkdf`,
`sha2`, `sha3` and on `x25519-dalek`; the exact versions and the few API differences are in
[rust/README.md](rust/README.md).

Compatibility is checked three ways: the Rust tests run this package's vector files unchanged; each side writes
cross-language vectors (`test/vectors/cross-ts.json`, `rust/tests/vectors/cross-rust.json`) that the other side
rebuilds byte for byte; and a differential fuzzer (`rust/examples/diff_fuzz.rs` driving
`scripts/diff-harness.ts`) compares both on random and broken inputs. The runs are recorded in [runs/](runs).

## Tests

`npm test` runs 52 tests:

- **NIST ACVP known answers** for ML-KEM-768 (key generation, encapsulation, decapsulation including modified
  ciphertexts) and ML-DSA-65 signature verification, copied unchanged from the NIST ACVP server into `test/vectors/`.
- **RFC vectors** for X25519 (RFC 7748), HKDF-SHA256 (RFC 5869) and XChaCha20-Poly1305 (CFRG draft A.3.1).
- **Our own vectors** (`test/vectors/hybrid-v1.json`) for the combiner and the sealed box, so a second
  implementation can match byte for byte.
- **Cross-language vectors** made by the Rust crate, rebuilt here byte for byte.
- **X-Wing cross-check**: suite 2's key pair and shared secret rebuilt by hand from the draft and compared with the
  library; suite negotiation, suite-list encoding and the anti-downgrade transcript.
- Round trips, a flipped bit in every part of every format, wrong keys, contexts and bindings, expired boxes,
  swapped pairing offers and answers, replayed and reflected session frames.

## Limits

- Not audited. JavaScript can't promise that secrets are wiped from memory; `wipe` is best effort.
- A sealed box hides the sender. Use a signed box when the receiver must know who sent it.
- The pairing check number is only as good as the user who compares it.
- The card flow keeps the server from *storing* card details in plain text. A server that is fully compromised
  while a card is being issued can still read that card.

## License

MIT, see [LICENSE](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
