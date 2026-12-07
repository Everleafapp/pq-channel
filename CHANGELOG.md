# Changelog

## Unreleased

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
