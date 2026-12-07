/** Known answers for the classical parts: X25519 (RFC 7748), HKDF-SHA256 (RFC 5869), XChaCha20-Poly1305 (CFRG draft). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { bytesToHex, hexToBytes } from "../src/bytes.js";

test("X25519: RFC 7748 section 6.1", () => {
  const a = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const b = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  assert.equal(bytesToHex(x25519.getPublicKey(a)), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  assert.equal(bytesToHex(x25519.getPublicKey(b)), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  const k = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
  assert.equal(bytesToHex(x25519.getSharedSecret(a, x25519.getPublicKey(b))), k);
  assert.equal(bytesToHex(x25519.getSharedSecret(b, x25519.getPublicKey(a))), k);
});

test("HKDF-SHA256: RFC 5869 test case 1", () => {
  const okm = hkdf(sha256, new Uint8Array(22).fill(0x0b), hexToBytes("000102030405060708090a0b0c"), hexToBytes("f0f1f2f3f4f5f6f7f8f9"), 42);
  assert.equal(bytesToHex(okm), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
});

test("XChaCha20-Poly1305: draft-irtf-cfrg-xchacha-03 appendix A.3.1", () => {
  const pt = new TextEncoder().encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const aad = hexToBytes("50515253c0c1c2c3c4c5c6c7");
  const key = hexToBytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const iv = hexToBytes("404142434445464748494a4b4c4d4e4f5051525354555657");
  const out = xchacha20poly1305(key, iv, aad).encrypt(pt);
  assert.equal(
    bytesToHex(out),
    "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" +
      "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" +
      "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" +
      "21f9664c97637da9768812f615c68b13b52e" +
      "c0875924c1c7987947deafd8780acf49",
  );
});
