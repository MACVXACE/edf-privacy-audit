// Cross-engine parity: the TypeScript engine must give the same normalized scan, DataBOM and scrub results as the
// Python engine on every parity-corpus file (goldens.json), and must match the hand-written spec.json directly.
// Generate the corpus first:  make parity   (or: python3 -I testkit/gen_parity_corpus.py --goldens --check-manifest)
import { createHash, webcrypto } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { generateDatabom, normalizeBom } from "../src/engine/databom";
import { LayoutError } from "../src/engine/layout";
import { normalizeScan, scanSource, vocabSet } from "../src/engine/scan";
import { scrubBytes } from "../src/engine/scrub";
import { Sha256 } from "../src/engine/sha256";
import { fromBytes } from "../src/engine/source";

const ROOT = join(__dirname, "..", "..", "testkit", "parity");
const BUILD = join(ROOT, "build");
const spec = JSON.parse(readFileSync(join(ROOT, "spec.json"), "utf8"));
if (!existsSync(join(BUILD, "goldens.json"))) {
  throw new Error("Parity corpus missing: run `make parity` (python3 -I testkit/gen_parity_corpus.py --goldens) first.");
}
const goldens = JSON.parse(readFileSync(join(BUILD, "goldens.json"), "utf8"));
const DEMO = spec.vocabs.demo as string[];

async function runTs(path: string, vocabEntries: string[]) {
  const bytes = new Uint8Array(readFileSync(path));
  const vocab = vocabSet(vocabEntries);
  const name = path.split("/").pop()!;
  const out: Record<string, unknown> = {};
  const isEdf = /\.(edf|bdf)$/i.test(name);
  if (isEdf) {
    try {
      out.scan = normalizeScan(await scanSource(fromBytes(bytes), name, vocab));
    } catch (e) {
      if (!(e instanceof LayoutError)) throw e;
      out.scan = { error: "LayoutError" };
    }
    if (!("error" in (out.scan as object))) {
      const { report, out: o } = await scrubBytes(bytes, vocab);
      const { reason: _r, keep_time: _k, ruleset: _s, ...rest } = report;
      out.scrub = rest;
      if (o) out.scrubOutSha = createHash("sha256").update(o).digest("hex");
    }
  }
  out.databom = normalizeBom(await generateDatabom([{ relPath: name, src: fromBytes(bytes) }],
    { toolVersion: "x", keepVocab: vocab, redactPaths: true }));
  return out;
}

function pyGold(g: Record<string, any>) {
  const scan = g.scan && "error" in g.scan ? { error: "LayoutError" } : g.scan;
  return { scan, scrub: g.scrub, databom: g.databom };
}

describe("spec.json (hand-written) and goldens.json (Python engine)", () => {
  for (const c of spec.cases) {
    it(`${c.id} ${c.file}`, async () => {
      const ts = await runTs(join(BUILD, "named", c.file), spec.vocabs[c.vocab]);
      const g = pyGold(goldens.cases[c.id]);
      // 1) against the hand-written spec
      if (c.error) {
        expect(ts.scan).toEqual({ error: "LayoutError" });
      } else if (c.databom) {
        const comp = (ts.databom as any).components[0];
        const f = comp.properties.find((p: any) => p.name === "edf-privacy-audit:findings").value;
        expect(f === "none" ? [] : f.split(",")).toEqual(c.databom);
      } else {
        const s = ts.scan as any;
        expect([...new Set(s.findings.map((f: any) => f.code))].sort()).toEqual(c.codes);
        expect(s.audit_status).toBe(c.status);
        expect((ts.scrub as any).status).toBe(c.scrub);
      }
      // 2) byte-for-byte agreement with the Python engine
      if (g.scan) expect(ts.scan).toEqual(g.scan);
      if (g.scrub) {
        expect(ts.scrub).toEqual(g.scrub);
        if (g.scrub.status === "scrubbed") expect(ts.scrubOutSha).toBe(g.scrub.output_sha256);
      }
      expect(ts.databom).toEqual(g.databom);
    });
  }
});

describe("200-mutant corpus (seed 20261225) matches the Python engine", () => {
  const names = Object.keys(goldens.mutants);
  it("has 200 mutants", () => expect(names.length).toBe(200));
  for (const name of names) {
    it(name, async () => {
      const ts = await runTs(join(BUILD, "mutants", name), DEMO);
      const g = pyGold(goldens.mutants[name]);
      expect(ts.scan).toEqual(g.scan);
      if (g.scrub) expect(ts.scrub).toEqual(g.scrub);
      expect(ts.databom).toEqual(g.databom);
    });
  }
});

describe("incremental SHA-256", () => {
  it("matches node:crypto for lengths 0..300 and chunked 3 MiB input", () => {
    for (let n = 0; n <= 300; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 131 + n) & 0xff);
      expect(new Sha256().update(b).hex()).toBe(createHash("sha256").update(b).digest("hex"));
    }
    const big = new Uint8Array(3 * 1024 * 1024 + 17).map((_, i) => (i * 7) & 0xff);
    const h = new Sha256();
    for (let o = 0; o < big.length; o += 65537) h.update(big.subarray(o, o + 65537));
    expect(h.hex()).toBe(createHash("sha256").update(big).digest("hex"));
  });
  it("matches WebCrypto digest", async () => {
    const b = new Uint8Array(100000).map((_, i) => (i * 31) & 0xff);
    const d = new Uint8Array(await webcrypto.subtle.digest("SHA-256", b));
    expect(new Sha256().update(b).hex()).toBe(Buffer.from(d).toString("hex"));
  });
});
