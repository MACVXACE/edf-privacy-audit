// Benchmark entry: runs the web engine's streaming scan (and optionally the DataBOM hash pass) on a file from
// disk in Node, through the same ByteSource interface the browser uses. Bundled by bench/vite.bench.config.ts.
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { hashEdf } from "../src/engine/databom";
import { readLayout } from "../src/engine/layout";
import { scanLayout } from "../src/engine/scan";
import type { ByteSource } from "../src/engine/source";

const [path, mode] = process.argv.slice(2);
const fd = openSync(path, "r");
const src: ByteSource = {
  size: fstatSync(fd).size,
  async read(offset, length) {
    const n = Math.max(0, Math.min(length, this.size - offset));
    const buf = new Uint8Array(n);
    let got = 0;
    while (got < n) {
      const r = readSync(fd, buf, got, n - got, offset + got);
      if (r === 0) break;
      got += r;
    }
    return got === n ? buf : buf.subarray(0, got);
  },
};
let peak = 0;
const timer = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 5);
const t0 = performance.now();
const L = await readLayout(src);
const tHeader = performance.now() - t0;
const res = await scanLayout(src, L, new Set());
const tScan = performance.now() - t0;
let tHash: number | null = null;
let sig: string | null = null;
if (mode === "hash") {
  const t1 = performance.now();
  [, sig] = await hashEdf(src, L);
  tHash = performance.now() - t1;
}
peak = Math.max(peak, process.memoryUsage().rss);
clearInterval(timer);
closeSync(fd);
console.log(JSON.stringify({
  header_ms: tHeader, scan_ms: tScan, hash_ms: tHash, signal_sha256: sig, peak_rss_mib: peak / 2 ** 20,
  records_scanned: res.coverage.records_scanned, annotation_bytes_scanned: res.coverage.annotation_bytes_scanned,
  findings: res.findings.map((f) => f.code),
}));
