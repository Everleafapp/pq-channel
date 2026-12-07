/**
 * An encrypted two-way session after pairing. Each direction has its own key, and every frame carries a counter that
 * must go up, so frames can't be replayed, reflected back to the sender, or reordered without notice.
 *
 * Frame (bytes):  version(1) || kind(1) || counter(8, big-endian) || ciphertext(n + 16)
 * Nonce:          16 zero bytes || counter     (unique per key, as each counter is used once)
 * AAD:            header || counter || sessionId
 */
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { DecryptError } from "./aead.js";
import { concat, u64be, wipe } from "./bytes.js";
import { KIND, VERSION } from "./suite.js";

const HEADER = new Uint8Array([VERSION, KIND.frame]);
const MAX_COUNTER = 2n ** 63n;

export class Session {
  private sendKey: Uint8Array;
  private recvKey: Uint8Array;
  private sendCounter = 0n;
  private lastReceived = -1n;
  readonly sessionId: Uint8Array;

  constructor(sendKey: Uint8Array, recvKey: Uint8Array, sessionId: Uint8Array) {
    if (sendKey.length !== 32 || recvKey.length !== 32) throw new Error("session keys must be 32 bytes");
    this.sendKey = Uint8Array.from(sendKey);
    this.recvKey = Uint8Array.from(recvKey);
    this.sessionId = Uint8Array.from(sessionId);
  }

  private static nonce(counter: Uint8Array): Uint8Array {
    return concat(new Uint8Array(16), counter);
  }

  /** Encrypt one frame. */
  encrypt(plaintext: Uint8Array): Uint8Array {
    if (this.sendCounter >= MAX_COUNTER) throw new Error("session exhausted; pair again");
    const c = u64be(this.sendCounter++);
    const ct = xchacha20poly1305(this.sendKey, Session.nonce(c), concat(HEADER, c, this.sessionId)).encrypt(plaintext);
    return concat(HEADER, c, ct);
  }

  /** Decrypt one frame. Throws on a changed, replayed or out-of-order frame. */
  decrypt(frame: Uint8Array): Uint8Array {
    if (frame.length < 2 + 8 + 16 || frame[0] !== VERSION || frame[1] !== KIND.frame) throw new DecryptError("not a session frame");
    const c = frame.subarray(2, 10);
    const n = new DataView(c.buffer, c.byteOffset, 8).getBigUint64(0);
    if (n <= this.lastReceived) throw new DecryptError("replayed or out-of-order frame");
    let pt: Uint8Array;
    try {
      pt = xchacha20poly1305(this.recvKey, Session.nonce(c), concat(HEADER, c, this.sessionId)).decrypt(frame.subarray(10));
    } catch {
      throw new DecryptError();
    }
    this.lastReceived = n;
    return pt;
  }

  /** Forget the keys. */
  close(): void {
    wipe(this.sendKey, this.recvKey);
  }
}
