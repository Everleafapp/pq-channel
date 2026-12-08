# Changelog

## 0.2.0 (2026-12-08)

Beta, not audited.

- **Rust crate** in `rust/` (`pq-channel` 0.2.0), byte-compatible with this package: both suites, sealed and signed
  boxes, card boxes, notes, pairing, sessions and armor. Built on RustCrypto `ml-kem` 0.3.4, `ml-dsa` 0.1.2,
  `chacha20poly1305` 0.11.0, `hkdf`, `hmac`, `sha2`, `sha3` and on `x25519-dalek` 3.0.0. Ready for crates.io, not
  published.
- **Cross-language vectors** both ways: `test/vectors/cross-ts.json` (made here, `npm run vectors:cross`) and
  `rust/tests/vectors/cross-rust.json` (made by the crate); each side rebuilds the other's byte for byte.
- **Differential fuzzing** of the two implementations (`rust/examples/diff_fuzz.rs` with `scripts/diff-harness.ts`)
  and `cargo fuzz` targets for the Rust parsers. Runs in `runs/`.
- **Fix (found by the differential fuzzer):** a pairing label starting with U+FEFF made pairing fail key
  confirmation, because UTF-8 decoding dropped the leading byte order mark. `fromUtf8` now keeps it. Offers and
  answers without such a label are unchanged.
- package.json is ready for npm (no longer `private`, `publishConfig.access` public). Not published.
- Cipher suites: the first header byte names the suite. Suite 1 is the 0.1.0 hybrid, byte for byte. Suite 2 is
  X-Wing (draft-connolly-cfrg-xwing-kem-10) from `@noble/post-quantum` 0.7.1, experimental and opt-in on both ends
  (`seal(..., { suite: 2 })`, `open(..., { accept: [1, 2] })`); signed boxes pass both options through.
- `negotiate`, suite-list encoding and `negotiationTranscript` (anti-downgrade binding), with tests.
- `suiteOf(box)`.
- docs/CRYPTO-AGILITY.md: the rules for adding suites and a design for a non-lattice suite 3 (not built).

## 0.1.0 (2026-12-07)

First release. Beta, not audited.

- Hybrid KEM: X25519 + ML-KEM-768 (FIPS 203), combined with HKDF-SHA256 over both shared secrets and the transcript.
  One 32-byte seed per key pair.
- Sealed boxes with XChaCha20-Poly1305, context-bound keys, authenticated headers, optional padding.
- Optional ML-DSA-65 (FIPS 204) signatures and sign-then-seal boxes bound to the receiver.
- Card-details boxes bound to the card id, with an expiry and a fixed size.
- Encrypted payment notes bound to the payment, optionally signed.
- QR and typed-code pairing with key confirmation and a 6-digit check number; two-way sessions with replay and
  reflection protection.
- Tests: NIST ACVP vectors for ML-KEM-768 and ML-DSA-65, RFC vectors for X25519, HKDF and XChaCha20-Poly1305, our
  own deterministic vectors, round-trip and tamper tests.
