import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
/** Tests run from build/test; vectors stay in test/vectors. */
export function vectors<T>(name: string): T {
  return JSON.parse(readFileSync(join(here, "..", "..", "test", "vectors", name), "utf8")) as T;
}

export function flip(b: Uint8Array, i: number, bit = 1): Uint8Array {
  const c = Uint8Array.from(b);
  c[i] ^= bit;
  return c;
}
