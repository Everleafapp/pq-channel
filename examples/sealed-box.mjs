// Encrypt to a public key and open it again. Run after `npm run build`: node examples/sealed-box.mjs
import { armor, dearmor, generateKeyPair, open, seal } from "../dist/index.js";

const me = generateKeyPair();
const pk = armor("everleaf-pk", me.publicKey);
console.log("public key (share it):", pk.slice(0, 48) + "...", `(${pk.length} chars)`);

const box = armor("everleaf-box", seal(dearmor("everleaf-pk", pk), new TextEncoder().encode("hello, later"), { context: "demo" }));
console.log("sealed box:", box.slice(0, 48) + "...", `(${box.length} chars)`);

const text = new TextDecoder().decode(open(me.secretKey, dearmor("everleaf-box", box), { context: "demo" }));
console.log("opened:", text);
