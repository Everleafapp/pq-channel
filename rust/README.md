# pq-channel (Rust)

Hybrid post-quantum encryption for wallet data flows, **byte-compatible with the TypeScript package** in the same
repository: the same keys, sealed boxes, signed boxes, card boxes, payment notes, pairing messages and session
frames. A box sealed in one language opens in the other.

- Suite 1 (default): X25519 + ML-KEM-768 (FIPS 203), combined with HKDF-SHA256.
- Suite 2 (opt-in on both sides): X-Wing, draft-connolly-cfrg-xwing-kem-10.
- Payloads: XChaCha20-Poly1305. Optional sender signatures: ML-DSA-65 (FIPS 204).

> **Beta, not audited.** The protocol and this code are new and have had no independent review.

The shared secret holds while either X25519 or ML-KEM-768 holds. Nothing here is "quantum-proof".

## Use

```rust
use pq_channel::{generate_key_pair, open, seal, SealOptions};

let me = generate_key_pair(None).unwrap();                  // secret_key: a 32-byte seed
let o = SealOptions::with_context("memo:1");
let sealed = seal(&me.public_key, b"hello, later", &o).unwrap();
assert_eq!(open(me.secret_key.as_ref(), &sealed, &o).unwrap(), b"hello, later");
```

| What | Functions |
| --- | --- |
| Hybrid KEM | `generate_key_pair`, `encapsulate`, `decapsulate`, `SuiteId::XWing.*` |
| Sealed box | `seal`, `open`, `kind_of`, `suite_of` |
| Signed box | `seal_signed`, `open_signed`, `sign`, `verify` |
| Card details | `seal_card_details`, `open_card_details` |
| Payment notes | `seal_note`, `open_note` |
| Pairing | `pairing::create_offer`, `answer_offer`, `accept_answer` |
| Sessions | `Session` |
| Text form | `armor`, `dearmor` |

The wire formats are in [docs/PROTOCOL.md](https://github.com/Everleafapp/pq-channel/blob/main/docs/PROTOCOL.md).

## Crates it is built on

Exact versions are pinned in `Cargo.toml`.

| Job | Crate |
| --- | --- |
| ML-KEM-768 | `ml-kem` 0.3.4 (RustCrypto), with its FIPS 203 encapsulation-key check |
| ML-DSA-65 | `ml-dsa` 0.1.2 (RustCrypto) |
| X25519 | `x25519-dalek` 3.0.0 (on `curve25519-dalek` 5.1.0) |
| XChaCha20-Poly1305 | `chacha20poly1305` 0.11.0 (RustCrypto) |
| HKDF, HMAC, SHA-256 | `hkdf` 0.13.0, `hmac` 0.13.0, `sha2` 0.11.3 (RustCrypto) |
| SHA3-256, SHAKE256 (X-Wing) | `sha3` 0.12.0, `shake` 0.1.0 (RustCrypto) |
| Randomness | `getrandom` 0.4.4 |
| Card and note bodies | `serde_json` 1.0.157 |
| Wiping secrets | `zeroize` 1.9.2 |

X-Wing is assembled here from `ml-kem`, `x25519-dalek` and `sha3` so that an all-zero X25519 result is refused, as
the TypeScript package does. The tests check it against RustCrypto's `x-wing` 0.1.1 crate as well as against the
TypeScript package. We make no claim about the audit status of any of these crates; check each project.

## Differences from the TypeScript package

- **Signing keys are 32-byte seeds.** The TypeScript package keeps noble's 4032-byte expanded ML-DSA-65 secret key.
  `SigningKeyPair::expanded_secret_key()` gives that form; from TypeScript, `generateSigningKeyPair(seed)` with the
  same seed gives the same key.
- **Stricter when reading card and note bodies.** Inside an authenticated box, the TypeScript package accepts some
  JSON values its own sealer never writes (a number where a string belongs, for example); this crate refuses them.
  Boxes made by either package open in both.
- **Note key order.** This crate always writes `memo, invoice, amount, asset`. The TypeScript package keeps the
  caller's key order, so the bytes match when the caller uses that order. Either order opens in both.
- No `no_std` or WebAssembly build yet.

## Tests

`cargo test` runs:

- the TypeScript package's vector files, unchanged: `hybrid-v1.json`, NIST ACVP ML-KEM-768 (key generation,
  encapsulation, decapsulation) and ML-DSA-65 signature verification;
- **cross-language vectors** both ways: `tests/vectors/cross-ts.json` (made by the TypeScript package,
  `npm run vectors:cross`) and `tests/vectors/cross-rust.json` (made here, `cargo run --example gen_vectors`). Every
  value is rebuilt byte for byte on both sides, and the TypeScript tests check `cross-rust.json` too;
- suite 2 against RustCrypto `x-wing`, RFC 7748 for X25519, low-order points refused;
- behaviour tests ported from the TypeScript tests, and `proptest` round trips and never-panic checks.

### Differential fuzzing (Rust against TypeScript)

`examples/diff_fuzz.rs` starts the TypeScript harness (`scripts/diff-harness.ts`, built by `npm test` in the
repository root), feeds both implementations the same random inputs and compares every answer: KEM and
decapsulation of changed ciphertexts, sealing and opening changed boxes, card and note boxes, pairing in both
directions, session frames, base64url, armor, padding, suite lists, typed codes and signatures.

```sh
npm ci && npm test                      # in the repository root: builds the harness
cd rust && cargo run --release --example diff_fuzz -- --iterations 2000 --seed 1
```

`fuzz/` has `cargo-fuzz` targets for every parser (`cargo +nightly fuzz run open_box`). Recorded runs, including the
one difference the fuzzer found and its fix, are in [runs/](https://github.com/Everleafapp/pq-channel/tree/main/runs).

## License

MIT.
