/** NIST ACVP signature-verification tests for ML-DSA-65 (FIPS 204), external interface, pure mode, with context. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { hexToBytes } from "../src/bytes.js";
import { vectors } from "./helpers.js";

interface Dsa {
  sigVer: { tcId: number; pk: string; message: string; context: string; signature: string; testPassed: boolean; reason: string }[];
}

test("ML-DSA-65 sigVer matches NIST ACVP (accepts the valid, rejects every modified case)", () => {
  const v = vectors<Dsa>("ml-dsa-65.json");
  assert.ok(v.sigVer.some((t) => t.testPassed) && v.sigVer.some((t) => !t.testPassed));
  for (const t of v.sigVer) {
    let ok: boolean;
    try {
      ok = ml_dsa65.verify(hexToBytes(t.signature), hexToBytes(t.message), hexToBytes(t.pk), { context: hexToBytes(t.context) });
    } catch {
      ok = false;
    }
    assert.equal(ok, t.testPassed, `tcId ${t.tcId} (${t.reason})`);
  }
});
