// In-memory scrubber with the same six-check verifier as src/edf_privacy_audit/scrub.py. Output bytes are
// identical to the Python engine's (checked by web/test/parity.test.ts). The UI only calls it for files up to
// SCRUB_CAP_BYTES; larger files get the CLI command instead.
import { cmpBytes, fromLatin1, hex, key, rstrip, startsWith, utf8 } from "./bytes";
import { hashEdf } from "./databom";
import { type Layout, MAIN, MAIN_FIELDS, SIG_FIELDS, geometry, iterAnnotationSpans, readLayout, recordOffset } from "./layout";
import * as rules from "./rules";
import { scanLayout } from "./scan";
import { fromBytes } from "./source";
import { isBlank, serialize, tokenize } from "./tal";

export const SCRUB_CAP_BYTES = 128 * 1024 * 1024;
const BLANKED = ["transducer", "prefiltering", "reserved"];
export const CHECKS = ["size", "geometry", "signal_sha256", "timekeeping_onsets", "kept_annotations", "rescan_clean"] as const;

export interface ScrubReport {
  status: "scrubbed" | "refused";
  reason: string;
  refused_codes: string[];
  checks: Record<string, boolean>;
  signal_sha256_in: string | null;
  signal_sha256_out: string | null;
  output_sha256: string | null;
  timekeeping_onsets: number;
  removed_descriptions: number;
  kept: Record<string, number>;
  header_fields_rewritten: string[];
  signal_fields_blanked: string[];
  keep_time: boolean;
  ruleset: string;
}

function newHeader(L: Layout, keepTime: boolean): [Uint8Array, string[], string[]] {
  const m: Record<string, Uint8Array> = { ...L.main };
  let res = rstrip(m.reserved);
  const resS = String.fromCharCode(...res);
  if (!rules.SAFE_RESERVED.has(resS)) {
    const mk = ["EDF+C", "EDF+D", "BDF+C", "BDF+D"].find((x) => startsWith(res, fromLatin1(x)));
    res = fromLatin1(mk ?? "");
  }
  const repl: [string, Uint8Array][] = [
    ["patient", fromLatin1("X X X X")],
    ["recording", fromLatin1("Startdate X X X X")],
    ["startdate", fromLatin1("01.01.85")],
    ["reserved", res],
  ];
  if (!keepTime) repl.push(["starttime", fromLatin1("00.00.00")]);
  const changed: string[] = [];
  for (const [name, val] of repl) {
    const w = MAIN[name][1];
    const v = new Uint8Array(w).fill(0x20);
    v.set(val);
    if (cmpBytes(m[name], v) !== 0) changed.push(name);
    m[name] = v;
  }
  const out = new Uint8Array(256 * (L.ns + 1));
  for (const [name, off] of MAIN_FIELDS) out.set(m[name], off);
  const blanked: string[] = [];
  let o = 256;
  for (const [name, w] of SIG_FIELDS) {
    for (let i = 0; i < L.ns; i++) {
      let v = L.sig[name][i];
      if (BLANKED.includes(name)) {
        if (v.some((x) => x !== 0x20)) blanked.push(`${name}[${i}]`);
        v = new Uint8Array(w).fill(0x20);
      }
      out.set(v, o);
      o += w;
    }
  }
  return [out, changed, blanked];
}

function rewriteSpan(span: Uint8Array, k: number, vocab: Set<string>, kept: Map<string, number>, stats: { removed: number }): Uint8Array {
  const p = tokenize(span);
  const out: [Uint8Array, Uint8Array | null, Uint8Array[]][] = [];
  p.tals.forEach((t, j) => {
    let keep: Uint8Array[];
    if (k === 0 && j === 0 && t.start === 0 && t.descs.length && t.descs[0].length === 0) {
      keep = t.descs.slice(1).filter((d) => vocab.has(key(d)));
      stats.removed += t.descs.slice(1).filter((d) => !vocab.has(key(d)) && !isBlank(d)).length;
      out.push([t.onset, t.duration, [new Uint8Array(0), ...keep]]);
    } else {
      keep = t.descs.filter((d) => vocab.has(key(d)));
      stats.removed += t.descs.filter((d) => !vocab.has(key(d)) && !isBlank(d)).length;
      if (keep.length) out.push([t.onset, t.duration, keep]);
    }
    for (const d of keep) kept.set(key(d), (kept.get(key(d)) ?? 0) + 1);
  });

  stats.removed += p.loose.length;
  const n = serialize(out);
  if (n.length > span.length) throw new Error("scrubbed TAL longer than its span");
  const res = new Uint8Array(span.length);
  res.set(n);
  return res;
}

async function allowlistedMultiset(bytes: Uint8Array, L: Layout, vocab: Set<string>): Promise<Map<string, number>> {
  const c = new Map<string, number>();
  for await (const { data } of iterAnnotationSpans(fromBytes(bytes), L)) {
    for (const t of tokenize(data).tals) {
      for (const d of t.descs) {
        if (!vocab.has(key(d))) continue;
        const k = `${hex(t.onset)}|${t.duration === null ? "N" : "D" + hex(t.duration)}|${hex(d)}`;
        c.set(k, (c.get(k) ?? 0) + 1);
      }
    }
  }
  return c;
}

function mapEq(a: Map<string, number>, b: Map<string, number>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) if (b.get(k) !== v) return false;
  return true;
}

function onsetsEq(a: Uint8Array[], b: Uint8Array[]): boolean {
  return a.length === b.length && a.every((x, i) => cmpBytes(x, b[i]) === 0);
}

/** Scrub in memory. Throws LayoutError for unparseable input (CLI exit 2). Returns `out` only when scrubbed. */
export async function scrubBytes(input: Uint8Array, vocab: Set<string>, keepTime = false): Promise<{ report: ScrubReport; out?: Uint8Array }> {
  const rep: ScrubReport = {
    status: "refused", reason: "", refused_codes: [], checks: {}, signal_sha256_in: null, signal_sha256_out: null,
    output_sha256: null, timekeeping_onsets: 0, removed_descriptions: 0, kept: {}, header_fields_rewritten: [],
    signal_fields_blanked: [], keep_time: keepTime, ruleset: rules.RULESET,
  };
  const src = fromBytes(input);
  const L = await readLayout(src);
  const pre = await scanLayout(src, L, vocab, true);
  const bad = [...new Set(pre.findings.filter((f) => rules.INTEGRITY_CODES.has(f.code)).map((f) => f.code))].sort();
  if (bad.length) {
    rep.refused_codes = bad;
    rep.reason = "Integrity problem(s) " + bad.join(", ") + ": the file's layout cannot be trusted, so it was not rewritten. "
      + "Repair or re-export it, then scan again.";
    return { report: rep };
  }
  const keptIn = await allowlistedMultiset(input, L, vocab);
  const [, sigIn] = await hashEdf(src, L);
  const [hdr, changed, blanked] = newHeader(L, keepTime);
  rep.header_fields_rewritten = changed;
  rep.signal_fields_blanked = blanked;
  const out = new Uint8Array(input.length);
  out.set(hdr, 0);
  out.set(input.subarray(L.hb), L.hb);
  const kept = new Map<string, number>();
  const stats = { removed: 0 };
  const ann = L.annSignals.map((i, k) => [k, L.spans[i]] as const);
  for (let r = 0; r < L.nrecComplete; r++) {
    const base = recordOffset(L, r);
    for (const [k, sp] of ann) {
      const a = base + sp.offset;
      out.set(rewriteSpan(input.subarray(a, a + sp.length), k, vocab, kept, stats), a);
    }
  }
  rep.removed_descriptions = stats.removed;
  rep.kept = Object.fromEntries(
    [...kept.entries()].sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0)).map(([k, n]) => [utf8(fromLatin1(k)), n]),
  );

  const osrc = fromBytes(out);
  const L2 = await readLayout(osrc);
  const post = await scanLayout(osrc, L2, vocab, true);
  const keptOut = await allowlistedMultiset(out, L2, vocab);
  const [fshaOut, sigOut] = await hashEdf(osrc, L2);
  rep.signal_sha256_in = sigIn;
  rep.signal_sha256_out = sigOut;
  rep.output_sha256 = fshaOut;
  rep.timekeeping_onsets = post.onsets.length;
  rep.checks = {
    size: L2.fileSize === L.fileSize,
    geometry: JSON.stringify(geometry(L2)) === JSON.stringify(geometry(L)),
    signal_sha256: sigIn !== null && sigIn === sigOut,
    timekeeping_onsets: onsetsEq(pre.onsets, post.onsets),
    kept_annotations: mapEq(keptIn, keptOut),
    rescan_clean: post.findings.length === 0,
  };
  if (!Object.values(rep.checks).every(Boolean)) {
    const failed = CHECKS.filter((c) => !rep.checks[c]);
    rep.refused_codes = [...new Set(post.findings.map((f) => f.code))].sort();
    rep.reason = "Verifier check(s) failed: " + failed.join(", ")
      + (rep.refused_codes.length ? " (re-scan still reports " + rep.refused_codes.join(", ") + ")" : "") + ". No output was written.";
    return { report: rep };
  }
  rep.status = "scrubbed";
  return { report: rep, out };
}
