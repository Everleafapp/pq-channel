/**
 * Length padding (ISO/IEC 7816-4: a 0x80 byte, then zeros to the block size). Ciphertexts still show the padded
 * length, so pick a block that hides what matters: a 3-digit and a 4-digit CVV, a short and a long memo.
 */
export function pad(message: Uint8Array, block: number): Uint8Array {
  if (!Number.isInteger(block) || block < 1 || block > 65536) throw new Error("block must be 1..65536");
  const total = Math.ceil((message.length + 1) / block) * block;
  const out = new Uint8Array(total);
  out.set(message);
  out[message.length] = 0x80;
  return out;
}

export function unpad(padded: Uint8Array): Uint8Array {
  let i = padded.length - 1;
  while (i >= 0 && padded[i] === 0) i--;
  if (i < 0 || padded[i] !== 0x80) throw new Error("bad padding");
  return padded.subarray(0, i);
}
