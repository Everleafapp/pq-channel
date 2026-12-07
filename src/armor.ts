/**
 * Text form for keys and messages: `<label>:<base64url>`, safe in URLs, JSON, QR codes and chat.
 *
 *   everleaf-pk      hybrid public key (1216 bytes)
 *   everleaf-box     sealed box
 *   everleaf-card    card-details box
 *   everleaf-note    payment note
 *   everleaf-pair    pairing offer (the QR code)
 *   everleaf-answer  pairing answer
 */
import { fromBase64Url, toBase64Url } from "./bytes.js";

export type ArmorLabel = "everleaf-pk" | "everleaf-box" | "everleaf-card" | "everleaf-note" | "everleaf-pair" | "everleaf-answer" | "everleaf-sigpk";

export function armor(label: ArmorLabel, bytes: Uint8Array): string {
  return `${label}:${toBase64Url(bytes)}`;
}

export function dearmor(label: ArmorLabel, text: string): Uint8Array {
  const s = text.trim();
  const prefix = `${label}:`;
  if (!s.startsWith(prefix)) throw new Error(`expected "${prefix}..."`);
  return fromBase64Url(s.slice(prefix.length));
}
