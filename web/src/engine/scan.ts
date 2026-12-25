// epa-2.1 scanner; mirrors src/edf_privacy_audit/scanner.py (codes, severities, locations, spans, coverage).
import { isUtf8, key, latin1, strip, utf8 } from "./bytes";
import { type Layout, MAIN, SIG_FIELDS, iterAnnotationSpans, readLayout, sigFieldOffset } from "./layout";
import * as rules from "./rules";
import type { ByteSource } from "./source";
import { compare, isBlank, tokenize } from "./tal";

export const MAX_SPANS = 256;
const MAX_UNIQUE = 65536;
const SIG_TEXT_FIELDS = ["label", "transducer", "prefiltering"];

export interface Finding {
  severity: rules.Severity;
  location: string;
  code: string;
  message: string;
  sample: string;
  spans: [number, number][];
  span_count: number;
}

export interface Coverage {
  header_bytes_scanned: number;
  records_declared: number;
  records_scanned: number;
  partial_record_scanned: boolean;
  annotation_signals: number;
  annotation_bytes_scanned: number;
  trailing_bytes: number;
  file_bytes: number;
}

export interface ScanReport {
  path: string;
  format: string;
  is_plus: boolean;
  n_signals: number;
  n_records: number;
  ruleset: string;
  audit_status: "clean" | "findings" | "incomplete";
  coverage: Coverage;
  allowlisted: number;
  findings: Finding[];
}

class Acc {
  spans: [number, number][] = [];
  count = 0;
  add(off: number, len: number) {
    this.count++;
    if (this.spans.length < MAX_SPANS) this.spans.push([off, len]);
  }
}

function txt(b: Uint8Array, n = 80): string {
  return latin1(b).trim().slice(0, n);
}

function F(severity: rules.Severity, location: string, code: string, message: string, sample: string,
  spans: [number, number][], span_count: number): Finding {
  return { severity, location, code, message, sample, spans, span_count };
}

function headerFindings(L: Layout): Finding[] {
  const out: Finding[] = [];
  const m = L.main;
  if (rules.classifyPatient(m.patient)) {
    out.push(F("high", "main_header.patient", "PATIENT_ID_NOT_SCRUBBED",
      "Local patient identification field contains non-placeholder tokens.", txt(m.patient), [MAIN.patient], 1));
  }
  const rc = rules.classifyRecording(m.recording);
  if (rc) {
    const detail = rc === "edfplus_recording_startdate_present"
      ? "Recording Startdate subfield contains a real date or un-scrubbed tokens."
      : "Local recording identification field contains non-placeholder tokens.";
    out.push(F("high", "main_header.recording", "RECORDING_ID_NOT_SCRUBBED", detail, txt(m.recording), [MAIN.recording], 1));
  }
  const sd = rules.classifyStartdate(m.startdate);
  if (sd === "plausible" || sd === "post_2084") {
    out.push(F("high", "main_header.startdate", "REAL_STARTDATE",
      "Header startdate is not a standard anonymized sentinel (valid calendar date).", txt(m.startdate, 8), [MAIN.startdate], 1));
  } else if (sd === "malformed") {
    out.push(F("medium", "main_header.startdate", "MALFORMED_STARTDATE",
      "Header startdate is neither a sentinel nor a valid dd.mm.yy date; it may still encode a date.", txt(m.startdate, 8), [MAIN.startdate], 1));
  }
  if (!rules.reservedOk(m.reserved)) {
    out.push(F("medium", "main_header.reserved", "NONSTANDARD_RESERVED",
      "Main header reserved field contains unexpected free text.", txt(m.reserved, 44), [MAIN.reserved], 1));
  }
  let acc = new Acc();
  for (const n of ["patient", "recording", "startdate", "starttime", "header_bytes", "reserved", "n_records", "duration", "n_signals"]) {
    if (rules.nonAscii(m[n])) acc.add(...MAIN[n]);
  }
  if (acc.count) {
    out.push(F("medium", "main_header", "HEADER_NON_ASCII",
      `${acc.count} main-header field(s) contain bytes outside printable ASCII 32-126.`, "", acc.spans, acc.count));
  }
  const resIdx = L.sig.reserved.flatMap((v, i) => (strip(v).length ? [i] : []));
  if (resIdx.length) {
    acc = new Acc();
    for (const i of resIdx) acc.add(...sigFieldOffset(L, "reserved", i));
    const values = [...new Set(resIdx.map((i) => txt(L.sig.reserved[i], 32)))];
    out.push(F("medium", "signal_header.reserved", "NONSTANDARD_SIGNAL_RESERVED",
      `Per-signal reserved field is not blank in ${resIdx.length} signal(s) (index ${resIdx.join(", ")}).`,
      values.join("; ").slice(0, 160), acc.spans, acc.count));
  }
  const dated: [string, number][] = [];
  for (const n of SIG_TEXT_FIELDS) L.sig[n].forEach((v, i) => { if (rules.DATE_LIKE_RE.test(latin1(v))) dated.push([n, i]); });
  if (dated.length) {
    acc = new Acc();
    for (const [n, i] of dated) acc.add(...sigFieldOffset(L, n, i));
    const values = [...new Set(dated.map(([n, i]) => txt(L.sig[n][i])))];
    out.push(F("high", "signal_header.text", "SIGNAL_HEADER_DATE",
      "Date-like text in signal header field(s): " + dated.map(([n, i]) => `${n}[${i}]`).join(", ") + ".",
      values.join("; ").slice(0, 160), acc.spans, acc.count));
  }
  acc = new Acc();
  for (let i = 0; i < L.ns; i++) for (const [n] of SIG_FIELDS) if (rules.nonAscii(L.sig[n][i])) acc.add(...sigFieldOffset(L, n, i));
  if (acc.count) {
    const spans = [...acc.spans].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    out.push(F("medium", "signal_header", "HEADER_NON_ASCII",
      `${acc.count} signal-header field(s) contain bytes outside printable ASCII 32-126.`, "", spans, acc.count));
  }
  return out;
}

const INTEGRITY_SPANS: Record<string, [string, [number, number]]> = {
  UNKNOWN_VERSION_FIELD: ["main_header.version", [0, 8]],
  HEADER_GEOMETRY_MISMATCH: ["geometry", [184, 8]],
  RECORD_COUNT_MISMATCH: ["geometry", [236, 8]],
  NREC_UNKNOWN: ["geometry", [236, 8]],
};

export interface ScanResult {
  findings: Finding[];
  coverage: Coverage;
  allowlisted: number;
  onsets: Uint8Array[];
}

/** collectOnsets: keep every record's timekeeping onset (needed only by the scrub verifier). */
export async function scanLayout(src: ByteSource, L: Layout, vocab: Set<string>, collectOnsets = false): Promise<ScanResult> {
  const findings: Finding[] = L.integrity.map(([code, detail]) => {
    const [loc, span] = INTEGRITY_SPANS[code];
    return F(rules.CODES[code][0], loc, code,
      detail + " Bytes that cannot be located as EDF/BDF records were not inspected.", "", [span], 1);
  });
  findings.push(...headerFindings(L));
  const free = new Acc(), nonUtf8 = new Acc(), malformed = new Acc(), garbage = new Acc(), tkMissing = new Acc(), nonmono = new Acc();
  const unique = new Map<string, Uint8Array>();
  let nFree = 0, allowlisted = 0, annBytes = 0, partial = false;
  const onsets: Uint8Array[] = [];
  let prev: Uint8Array | null = null;

  const text = (off: number, d: Uint8Array) => {
    if (isBlank(d)) return;
    if (vocab.has(key(d))) {
      allowlisted++;
      return;
    }
    nFree++;
    free.add(off, d.length);
    if (unique.size < MAX_UNIQUE && !unique.has(key(d))) unique.set(key(d), d);
    if (!isUtf8(d)) nonUtf8.add(off, d.length);
  };

  for await (const { record: r, k, offset: off, data } of iterAnnotationSpans(src, L)) {
    annBytes += data.length;
    const complete = r < L.nrecComplete;
    partial = partial || !complete;
    const p = tokenize(data);
    if (p.malformed) malformed.add(off, data.length);
    if (p.garbageAfterPadding) garbage.add(off, data.length);
    const items: [number, Uint8Array][] = [];
    p.tals.forEach((t, j) => {
      t.descs.forEach((d, di) => {
        if (k === 0 && j === 0 && di === 0 && d.length === 0 && t.start === 0) return;
        items.push([t.descOffsets[di], d]);
      });
    });
    items.push(...p.loose);
    items.sort((a, b) => a[0] - b[0]);
    for (const [o, d] of items) text(off + o, d);
    if (L.isPlus && k === 0 && complete) {
      const t0 = p.tals[0];
      if (t0 && t0.start === 0 && t0.descs.length && t0.descs[0].length === 0) {
        if (prev !== null && compare(t0.onset, prev) <= 0) nonmono.add(off, t0.onset.length);
        if (collectOnsets) onsets.push(t0.onset.slice());
        prev = t0.onset.slice();
      } else {
        tkMissing.add(off, Math.min(data.length, 32));
      }
    }
  }
  if (malformed.count) findings.push(F("high", "tal_annotations", "TAL_MALFORMED",
    `${malformed.count} annotation span(s) do not follow the TAL grammar; their text is treated as free text.`, "", malformed.spans, malformed.count));
  if (garbage.count) findings.push(F("high", "tal_annotations", "TAL_GARBAGE_AFTER_PADDING",
    `${garbage.count} annotation span(s) carry non-zero bytes after the zero padding.`, "", garbage.spans, garbage.count));
  if (tkMissing.count) findings.push(F("high", "tal_annotations", "TIMEKEEPING_TAL_MISSING",
    `${tkMissing.count} EDF+/BDF+ data record(s) do not start with a timekeeping TAL (onset + empty annotation).`, "", tkMissing.spans, tkMissing.count));
  if (nonmono.count) findings.push(F("high", "tal_annotations", "NON_MONOTONIC_RECORD_ONSETS",
    `${nonmono.count} data record onset(s) are not later than the previous record's.`, "", nonmono.spans, nonmono.count));
  if (nFree) {
    const texts = [...unique.values()].map((d) => utf8(d).trim());
    let preview = texts.slice(0, 5).join("; ");
    if (texts.length > 5) preview += ` (+${texts.length - 5} more)`;
    const nUnique = unique.size >= MAX_UNIQUE ? `${unique.size}+` : String(unique.size);
    let msg = `Found ${nFree} non-empty annotation(s) (${nUnique} unique) in EDF/BDF Annotations channel; inspect for clinical free-text PHI.`;
    if (allowlisted) msg += ` ${allowlisted} allowlisted description(s) were not counted.`;
    findings.push(F("high", "tal_annotations", "NON_EMPTY_TAL_ANNOTATIONS", msg, preview.slice(0, 160), free.spans, free.count));
  }
  if (nonUtf8.count) findings.push(F("high", "tal_annotations", "TAL_NON_UTF8",
    `${nonUtf8.count} annotation(s) are not valid UTF-8 (EDF+ requires UTF-8).`, "", nonUtf8.spans, nonUtf8.count));
  const coverage: Coverage = {
    header_bytes_scanned: 256 * (L.ns + 1),
    records_declared: L.nrecDeclared,
    records_scanned: L.scannable ? L.nrecComplete : 0,
    partial_record_scanned: partial,
    annotation_signals: L.annSignals.length,
    annotation_bytes_scanned: annBytes,
    trailing_bytes: L.trailingBytes,
    file_bytes: L.fileSize,
  };
  return { findings, coverage, allowlisted, onsets };
}

export function auditStatus(findings: Finding[]): ScanReport["audit_status"] {
  if (findings.some((f) => rules.INTEGRITY_CODES.has(f.code))) return "incomplete";
  return findings.length ? "findings" : "clean";
}

export async function scanSource(src: ByteSource, path: string, vocab: Set<string> = new Set()): Promise<ScanReport & { layout: Layout }> {
  const L = await readLayout(src);
  const res = await scanLayout(src, L, vocab);
  return {
    path, format: L.format, is_plus: L.isPlus, n_signals: L.ns,
    n_records: L.scannable ? L.nrecComplete : L.nrecDeclared, ruleset: rules.RULESET,
    audit_status: auditStatus(res.findings), coverage: res.coverage, allowlisted: res.allowlisted,
    findings: res.findings, layout: L,
  };
}

/** Normalized form used for cross-engine parity (no messages or samples). */
export function normalizeScan(r: ScanReport) {
  return {
    format: r.format, is_plus: r.is_plus, n_signals: r.n_signals, n_records: r.n_records, audit_status: r.audit_status,
    allowlisted: r.allowlisted, coverage: r.coverage,
    findings: r.findings
      .map((f) => ({ code: f.code, severity: f.severity, location: f.location, spans: f.spans, span_count: f.span_count }))
      .sort((a, b) => (a.code < b.code ? -1 : a.code > b.code ? 1 : a.location < b.location ? -1 : a.location > b.location ? 1 : 0)),
  };
}

export function vocabSet(entries: string[]): Set<string> {
  const enc = new TextEncoder();
  return new Set(entries.map((e) => key(enc.encode(e))));
}
