import { Sha256 } from "../src/engine/sha256";
const buf = new Uint8Array(256 * 1024 * 1024).map((_, i) => i & 0xff);
const t0 = performance.now();
const h = new Sha256();
for (let o = 0; o < buf.length; o += 4 * 1024 * 1024) h.update(buf.subarray(o, o + 4 * 1024 * 1024));
const hx = h.hex();
const ms = performance.now() - t0;
console.log(JSON.stringify({ mib: 256, ms, mib_per_s: 256 / (ms / 1000), hex: hx.slice(0, 16) }));
