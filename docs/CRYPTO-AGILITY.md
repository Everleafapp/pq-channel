# Crypto agility: cipher suites

Written 2026-12-07. pq-channel 0.1.0 had exactly one cipher suite and no negotiation, on purpose: fewer choices,
fewer ways to get it wrong. This page explains how a second suite is added without breaking 0.1.0 messages, why
X-Wing is the second one, and what a third could be.

## Why have more than one suite

- **A component may break or be deprecated.** ML-KEM-768 is a NIST standard (FIPS 203), but lattice cryptography
  is younger than elliptic curves; a hybrid with X25519 covers today's attackers if ML-KEM falls, but a suite
  without lattices is the only cover if ML-KEM falls after X25519 has.
- **Interoperability.** X-Wing (draft-connolly-cfrg-xwing-kem, an IETF CFRG Internet-Draft; revision 10 checked
  on 2026-12-07) is a general-purpose X25519 + ML-KEM-768 KEM with a fixed combiner. Our suite 1 uses the same two
  components with our own HKDF-SHA256 combiner, so it does not interoperate with X-Wing implementations.
- **Agility without a flag day.** Old messages must keep opening, and old clients must refuse what they cannot read
  instead of misreading it.

## Wire format

The first byte of every pq-channel message was already a version byte (0x01). It now names the **cipher suite**.
Version-1 messages are suite-1 messages, byte for byte; nothing about them changed, and the deterministic test
vectors still pass.

| Suite | KEM | AEAD | Status | Public key | Encapsulation |
|---|---|---|---|---|---|
| 1 | X25519 + ML-KEM-768, HKDF-SHA256 combiner over both secrets and the transcript (PROTOCOL.md) | XChaCha20-Poly1305 | stable, the default | 1,216 B | 1,120 B |
| 2 | X-Wing (draft-connolly-cfrg-xwing-kem-10): ML-KEM-768 + X25519, SHA3-256 combiner | XChaCha20-Poly1305 | experimental, opt-in | 1,216 B | 1,120 B |
| 3 | reserved: a hybrid with a non-lattice KEM (see below) | | design only | | |

Suite 2 comes from `@noble/post-quantum` 0.7.1 (pinned), which exports X-Wing as `ml_kem768_x25519`. The tests
rebuild an X-Wing key pair and shared secret by hand from the draft's definitions (SHAKE256 key expansion,
`SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")`) and check they match the library.

## Rules

1. **The suite byte is authenticated.** It is part of the header that goes into the AEAD's associated data and the
   key derivation. Relabelling a suite-2 box as suite 1 fails to open (tested).
2. **Opt-in on both ends.** `seal` uses suite 1 unless the caller passes `suite: 2`; `open` accepts suite 1 unless
   the caller passes `accept: [1, 2]`. A message in a suite the receiver did not accept is refused with a clear
   error, never tried with another suite.
3. **Keys are per suite.** Both suites take a 32-byte seed as the secret key, but they expand it differently and
   give different public keys. A suite-1 public key is refused as a suite-2 key. Use one seed per suite; publish a
   public key together with its suite id.
4. **Negotiation picks the initiator's first preference that the responder also supports.** Unknown ids from the
   peer are ignored (it may be newer); unknown ids in our own list are an error. `DEFAULT_SUITES` is `[1]`, so
   code that does not opt in never selects an experimental suite.
5. **Downgrade protection.** In an interactive protocol both sides hash both offered lists and the choice
   (`negotiationTranscript`) into their key schedule. If anyone strips a suite from a list in transit, the two
   transcripts differ and the keys do not match. Sealed boxes have no negotiation: the sender picks from the
   recipient's published suite, so there is nothing to downgrade.
6. **A suite never changes meaning.** If the X-Wing draft changes its construction before it becomes an RFC, the
   new construction gets a new id; suite 2 stays draft-10.

## What uses suites today

- Sealed boxes (`seal`, `open`) and signed boxes (`sealSigned`, `openSigned`, which pass `suite` and `accept`
  through).
- Card-details boxes, payment notes, pairing and sessions are still suite 1 only. Adding negotiation there means putting a suite list in the pairing
  offer and the transcript hash in the session key derivation; that is the next step, and it is a protocol change
  that needs its own vectors.

## Suite 3: a non-lattice KEM

ML-KEM and X25519 rest on two different problems. If both were broken (lattices by a classical or quantum
advance, curves by a quantum computer), suites 1 and 2 would fall together. A third suite would combine X25519
with a KEM from a different family:

- **HQC** (code-based). NIST selected it on 2025-03-11 as a second, backup KEM to ML-KEM, with a draft standard
  expected about a year later and a final one in 2027
  ([NIST](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption)).
- **Classic McEliece** (code-based). Very large public keys (hundreds of kilobytes), so a poor fit for QR pairing
  and payment notes; fine for long-lived recipient keys.

Not built yet: there is no pinned, audited JavaScript implementation we would ship, and NIST's HQC standard is not
final. When both exist, suite 3 would be `X25519 + HQC-192` (or a three-way `X25519 + ML-KEM-768 + HQC`) with the
same rules as above.
