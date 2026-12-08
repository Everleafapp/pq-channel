# pq-channel v1: protocol

One suite, no negotiation:

| Part | Choice | Standard |
| --- | --- | --- |
| Classical key exchange | X25519 | RFC 7748 |
| Post-quantum key exchange | ML-KEM-768 | NIST FIPS 203 |
| Combiner / KDF | HKDF-SHA256 | RFC 5869 |
| Encryption | XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha |
| Signatures (optional) | ML-DSA-65 | NIST FIPS 204 |

Suite string: `everleaf/pq-channel/v1 X25519+ML-KEM-768 HKDF-SHA256 XChaCha20-Poly1305`.

All primitives come from the `@noble` libraries (`@noble/curves`, `@noble/post-quantum`, `@noble/hashes`,
`@noble/ciphers`), pinned to exact versions. ML-KEM-768 and ML-DSA-65 are checked against NIST ACVP vectors in
`test/`, and X25519, HKDF and XChaCha20-Poly1305 against their RFC/draft vectors.

## Keys

A secret key is a 32-byte seed. Both component keys come from it:

```
okm         = HKDF-SHA256(ikm = seed, salt = SUITE || " keygen", info = "x25519 || ml-kem-768 seed", L = 96)
x25519_sk   = okm[0..32]
mlkem_seed  = okm[32..96]                       (d || z for ML-KEM.KeyGen_internal)
public key  = X25519(x25519_sk, 9) || ML-KEM-768 encapsulation key      (32 + 1184 = 1216 bytes)
```

## Hybrid KEM

```
Encaps(pk):
  eph_sk, m      random (32 + 32 bytes)
  ss_x           = X25519(eph_sk, pk_x)                  reject all-zero output (low-order point)
  ct, ss_k       = ML-KEM-768.Encaps(pk_k, m)
  enc            = X25519(eph_sk, 9) || ct               (32 + 1088 = 1120 bytes)
  prk            = HKDF-Extract(salt = SUITE, ikm = ss_k || ss_x)
  ss             = HKDF-Expand(prk, "hybrid-kem" || SHA-256("hybrid-kem" || enc || pk), 32)
```

`Decaps` recomputes the same from the secret key. ML-KEM uses implicit rejection, so a changed ciphertext gives
an unrelated secret and the failure shows up at the AEAD step.

Why both: X25519 is well understood and protects against flaws that might yet be found in ML-KEM. ML-KEM protects
against a future quantum computer, which would break X25519. The secret is safe while either one holds. Putting
both ciphertexts and the full recipient key into the KDF stops component swaps and ciphertext reuse across keys.

## Sealed box

```
header    = version (0x01) || kind (seal 0x01, signed 0x02, note 0x03, card 0x04)
enc, ss   = Encaps(recipient_pk)
key||nonce= HKDF-Expand(prk = ss, info = "seal" || len32(header || len32(context)), 56)
ct        = XChaCha20-Poly1305(key, nonce, aad = header || len32(aad)).Encrypt(pad?(plaintext))
box       = header || enc || ct
```

`len32(x)` is a 4-byte big-endian length followed by `x`. Each box uses a fresh KEM secret, so a derived nonce is
safe. `context` names what the box is for (`card:<id>`, `note:<binding>`); opening with another context fails.

Signed boxes sign `"signed-seal" || fingerprint(recipient_pk) || len32(context) || message` with ML-DSA-65 (context
string `everleaf/pq-channel/v1`) and seal `signature || message`. The fingerprint stops a receiver from re-sealing a
signed message to someone else.

## Card details

Plaintext: JSON `{v, pan, cvv, expMonth, expYear, name?, notAfter}`, padded to 128 bytes, kind `card`, context
`card:<cardId>`. The device refuses a box after `notAfter` (default 10 minutes after sealing). The server seals the
issuer's answer to the device's public key as soon as it arrives and stores only the box.

## Payment notes

Plaintext: JSON `{v, memo?, invoice?, amount?, asset?}`, padded to 64 bytes, context `note:<binding>`. The binding
names the payment (`<chain>:<invoice or reference>`), so a note can't be shown next to another payment. Optional
sender signature (signed box).

## Pairing

```
Offer   (initiator, QR or relay):   0x01 0x10 || session_id(16) || created_at(u64) || len8(label) || label || pk_i
Answer  (responder):                0x01 0x11 || session_id || enc || pk_r(device key) || tag(32) || len8(label) || label

enc, ss   = Encaps(pk_i)                                           (on the responder)
T         = SHA-256("pairing transcript" || len32(offer) || len32(pk_r) || len32(enc) || len32(label_r))
prk       = HKDF-Extract(salt = SUITE || " pairing", ss)
okm       = HKDF-Expand(prk, "pairing keys" || T, 104)
k_i2r, k_r2i, k_confirm = okm[0..32], okm[32..64], okm[64..96]
SAS       = u64be(okm[96..104]) mod 1 000 000, six digits
tag       = HMAC-SHA256(k_confirm, "responder confirms" || T)
```

The initiator checks `tag`, then both screens show the SAS and the user confirms they match. Offers expire after
5 minutes. Typed codes are the first 40 bits of the session id in Crockford base32 (`XXXX-XXXX`): the code finds the
offer on a relay, and the SAS is what authenticates it.

Labels are UTF-8 (at most 32 bytes) and are hashed as the exact bytes that were sent. Decoders must keep every
byte, including a leading byte order mark (U+FEFF); a decoder that drops it computes a different `T` and the
pairing fails key confirmation (the TypeScript package did this before 0.2.0).

Session frames: `0x01 0x20 || counter(u64) || XChaCha20-Poly1305(k_dir, 0^16 || counter, aad = header || counter
|| session_id)`. Counters must go up; a receiver drops anything not newer than the last frame it accepted.

## Sizes (exact)

| Item | Bytes | Text (`armor`) |
| --- | --- | --- |
| Public key | 1216 | 1634 chars |
| Secret key (seed) | 32 | n/a |
| Sealed box overhead | 1138 (2 + 1120 + 16) | |
| Card-details box | 1266 | |
| Pairing offer, empty label | 1243 | about 1680 chars, fits one QR code |
| ML-DSA-65 public key / signature | 1952 / 3309 | |
