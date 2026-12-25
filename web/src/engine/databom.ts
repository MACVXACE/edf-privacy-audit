// CycloneDX 1.7 DataBOM emitter; mirrors src/edf_privacy_audit/databom.py field for field.
import { enc, latin1, lower, rstrip, strip } from "./bytes";
import { type Layout, LayoutError, WINDOW, readLayout, recordOffset } from "./layout";
import * as rules from "./rules";
import { scanLayout } from "./scan";
import { Sha256 } from "./sha256";
import { type ByteSource, chunks } from "./source";

export const SUPPORTED_SUFFIXES = [".edf", ".bdf", ".vmrk", ".vhdr", "_scans.tsv", "_events.tsv"];
export const RESIDUAL_UNVERIFIED_SURFACES = [
  "raw_waveform_biometrics_reidentification",
  "edf_signal_header_free_text_label_physdim_transducer_prefiltering",
  "bids_events_tsv_free_text",
  "brainvision_vhdr_free_text",
  "tabular_quasi_identifiers_participants_tsv",
];
const P = "edf-privacy-audit:";

export async function sha256Source(src: ByteSource): Promise<string> {
  const h = new Sha256();
  for await (const c of chunks(src, 0, src.size)) h.update(c);
  return h.hex();
}

/** One streaming pass: SHA-256 of the whole file and signal_sha256 (non-annotation spans only). */
export async function hashEdf(src: ByteSource, L: Layout): Promise<[string, string | null]> {
  const fh = new Sha256();
  if (!L.scannable) {
    for await (const c of chunks(src, 0, src.size)) fh.update(c);
    return [fh.hex(), null];
  }
  const sh = new Sha256();
  const keep = L.spans.filter((sp) => !L.annSignals.includes(sp.signal));
  fh.update(await src.read(0, L.hb));
  const per = Math.max(1, Math.floor(WINDOW / L.recSize));
  let r = 0;
  while (r < L.nrecComplete) {
    const n = Math.min(per, L.nrecComplete - r);
    const buf = await src.read(recordOffset(L, r), n * L.recSize);
    fh.update(buf);
    for (let j = 0; j < n; j++) {
      const base = j * L.recSize;
      for (const sp of keep) sh.update(buf.subarray(base + sp.offset, base + sp.offset + sp.length));
    }
    r += n;
  }
  const tail = recordOffset(L, L.nrecComplete);
  for await (const c of chunks(src, tail, src.size - tail)) fh.update(c);
  return [fh.hex(), sh.hex()];
}

export interface FileAudit {
  status: "pass" | "fail" | "incomplete";
  findings: string[];
  byteRange: string;
  sha256: string;
  extra: [string, string][];
  format: string;
}

export async function auditEdfBdf(src: ByteSource, vocab: Set<string>): Promise<FileAudit> {
  let L: Layout;
  try {
    L = await readLayout(src);
  } catch (e) {
    if (!(e instanceof LayoutError)) throw e;
    const size = src.size;
    return {
      status: "incomplete", findings: [size < 256 ? "truncated_header" : "unparseable_header"],
      byteRange: size >= 256 ? "0-255" : `0-${Math.max(size - 1, 0)}`, sha256: await sha256Source(src),
      extra: [["records_scanned", "0"], ["annotation_bytes_scanned", "0"]], format: "EDF/BDF",
    };
  }
  const res = await scanLayout(src, L, vocab);
  const [fileSha, sigSha] = await hashEdf(src, L);
  const codes: string[] = [];
  for (const f of res.findings) {
    let c: string | null;
    if (f.code === "PATIENT_ID_NOT_SCRUBBED") c = rules.classifyPatient(L.main.patient);
    else if (f.code === "RECORDING_ID_NOT_SCRUBBED") c = rules.classifyRecording(L.main.recording);
    else c = rules.CODES[f.code][1];
    if (c && !codes.includes(c)) codes.push(c);
  }
  const incomplete = res.findings.some((f) => rules.INTEGRITY_CODES.has(f.code));
  const extra: [string, string][] = [
    ["startdate_class", rules.classifyStartdate(L.main.startdate)],
    ["records_scanned", String(res.coverage.records_scanned)],
    ["annotation_bytes_scanned", String(res.coverage.annotation_bytes_scanned)],
    ["trailing_bytes", String(res.coverage.trailing_bytes)],
    ["allowlisted_descriptions", String(res.allowlisted)],
  ];
  if (sigSha) extra.push(["signal_sha256", sigSha]);
  return {
    status: incomplete ? "incomplete" : codes.length ? "fail" : "pass", findings: codes,
    byteRange: `0-${256 * (L.ns + 1) - 1},annotation_spans`, sha256: fileSha, extra, format: "EDF/BDF",
  };
}

/** Split into lines the way Python iterates a binary file (each line keeps its trailing \n). */
async function* lines(src: ByteSource): AsyncGenerator<Uint8Array> {
  let carry = new Uint8Array(0);
  for await (const c of chunks(src, 0, src.size)) {
    const buf = new Uint8Array(carry.length + c.length);
    buf.set(carry);
    buf.set(c, carry.length);
    let s = 0;
    for (let i = 0; i < buf.length; i++) {
      if (buf[i] === 0x0a) {
        yield buf.subarray(s, i + 1);
        s = i + 1;
      }
    }
    carry = buf.slice(s);
  }
  if (carry.length) yield carry;
}

export async function auditVmrk(src: ByteSource): Promise<{ status: "pass" | "fail"; findings: string[] }> {
  const codes = new Set<string>();
  for await (const line of lines(src)) for (const c of rules.vmrkLineCodes(line)) codes.add(c);
  const ordered = ["vmrk_embedded_timestamp", "vmrk_comment_marker_present"].filter((c) => codes.has(c));
  return { status: ordered.length ? "fail" : "pass", findings: ordered };
}

export async function auditScansTsv(src: ByteSource): Promise<{ status: "pass" | "fail"; findings: string[] }> {
  let idx: number | null = null;
  let seen = false;
  for await (let line of lines(src)) {
    line = rstrip(line, [0x0d, 0x0a]);
    if (!strip(line, [0x20, 0x09, 0x0a, 0x0d, 0x0b, 0x0c]).length) continue;
    const cols: Uint8Array[] = [];
    let s = 0;
    for (let i = 0; i <= line.length; i++) {
      if (i === line.length || line[i] === 0x09) {
        cols.push(line.subarray(s, i));
        s = i + 1;
      }
    }
    if (!seen) {
      seen = true;
      const heads = cols.map((c) => latin1(lower(strip(c, [0x20, 0x09, 0x0a, 0x0d, 0x0b, 0x0c]))));
      idx = heads.includes("acq_time") ? heads.indexOf("acq_time") : null;
      if (idx === null) break;
      continue;
    }
    if (idx !== null && idx < cols.length && rules.ISO_DATE_RE.test(latin1(cols[idx]))) {
      return { status: "fail", findings: ["scans_tsv_iso_acq_time"] };
    }
  }
  return { status: "pass", findings: [] };
}

export function redactName(rel: string): string {
  const h = new Sha256().update(enc.encode(rel)).hex();
  return "sha256:" + h.slice(0, 16);
}

export interface BomEntry { relPath: string; src: ByteSource }

function pathCmp(a: string, b: string): number {
  const pa = a.split("/");
  const pb = b.split("/");
  for (let i = 0; i < Math.min(pa.length, pb.length); i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return pa.length - pb.length;
}

export function isSupported(name: string): boolean {
  const low = name.toLowerCase();
  return SUPPORTED_SUFFIXES.some((s) => low.endsWith(s));
}

export async function generateDatabom(
  entries: BomEntry[],
  opts: { datasetName?: string; rootName?: string; toolVersion: string; keepVocab?: Set<string>; redactPaths?: boolean;
    serialNumber?: string; timestamp?: string },
): Promise<Record<string, unknown>> {
  const vocab = opts.keepVocab ?? new Set<string>();
  const redact = !!opts.redactPaths;
  const files = entries.filter((e) => isSupported(e.relPath.split("/").pop()!)).sort((a, b) => pathCmp(a.relPath, b.relPath));
  const counts = { pass: 0, fail: 0, incomplete: 0 };
  const components: Record<string, unknown>[] = [];
  for (const e of files) {
    const base = e.relPath.split("/").pop()!;
    const low = base.toLowerCase();
    let status: FileAudit["status"], findings: string[], fmt: string, byteRange: string, digest: string;
    let extra: [string, string][] = [];
    if (low.endsWith(".edf") || low.endsWith(".bdf")) {
      const r = await auditEdfBdf(e.src, vocab);
      ({ status, findings, byteRange, extra } = r);
      digest = r.sha256;
      fmt = "EDF/BDF";
    } else {
      let r: { status: "pass" | "fail"; findings: string[] };
      if (low.endsWith(".vmrk")) [r, fmt] = [await auditVmrk(e.src), "BrainVision-VMRK"];
      else if (low.endsWith("_scans.tsv")) [r, fmt] = [await auditScansTsv(e.src), "BIDS-Scans-TSV"];
      else [r, fmt] = [{ status: "pass", findings: [] }, "Electrophysiology-Sidecar"];
      ({ status, findings } = r);
      const size = e.src.size;
      byteRange = fmt === "Electrophysiology-Sidecar" ? "metadata-hash-only" : size ? `0-${size - 1}` : "empty";
      digest = await sha256Source(e.src);
    }
    counts[status]++;
    const name = redact ? redactName(e.relPath) : e.relPath;
    const props = [
      { name: P + "format", value: fmt },
      { name: P + "byte_range_checked", value: byteRange },
      { name: P + "audit_status", value: status },
      { name: P + "findings", value: findings.length ? findings.join(",") : "none" },
      ...extra.map(([k, v]) => ({ name: P + k, value: v })),
    ];
    components.push({
      type: "data", "bom-ref": `file:${name}`, name,
      hashes: [{ alg: "SHA-256", content: digest }],
      data: [{ type: "dataset", name: redact ? name : base, classification: "clinical-electrophysiology" }],
      properties: props,
    });
  }
  const failed = counts.fail + counts.incomplete;
  const ruleset = rules.RULESET;
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    serialNumber: opts.serialNumber ?? `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: opts.timestamp ?? new Date().toISOString(),
      tools: { components: [{ type: "application", name: "edf-privacy-audit", version: opts.toolVersion }] },
      component: { type: "data", "bom-ref": "dataset:root", name: opts.datasetName || (redact ? "redacted" : opts.rootName ?? "dataset") },
      properties: [
        { name: P + "zero_retention_mode", value: "true" },
        { name: P + "ruleset", value: ruleset },
        { name: P + "overall_status", value: failed === 0 ? "pass" : "fail" },
        { name: P + "files_audited", value: String(files.length) },
        { name: P + "files_passed", value: String(counts.pass) },
        { name: P + "files_failed", value: String(failed) },
        { name: P + "files_incomplete", value: String(counts.incomplete) },
        { name: P + "keep_vocab_entries", value: String(vocab.size) },
        { name: P + "paths_redacted", value: redact ? "true" : "false" },
        { name: P + "residual_unverified_surfaces", value: RESIDUAL_UNVERIFIED_SURFACES.join(",") },
      ],
    },
    components,
    declarations: {
      evidence: [
        {
          "bom-ref": "evidence:per-file-audit",
          propertyName: P + "findings",
          description:
            "Per-component audit_status, findings and coverage properties written by " +
            `edf-privacy-audit (ruleset ${ruleset}). A file whose bytes could not all be ` +
            "located as EDF/BDF records is marked incomplete and counted as failed.",
        },
        {
          "bom-ref": "evidence:residual-surfaces",
          propertyName: P + "residual_unverified_surfaces",
          description:
            "Surfaces this tool does not inspect, declared so that a pass is not read as covering " +
            "them: waveform re-identification, free text in signal label/physdim/transducer/prefiltering " +
            "fields, BIDS *_events.tsv text, BrainVision .vhdr text, participants.tsv quasi-identifiers.",
        },
      ],
      claims: [
        {
          "bom-ref": "claim:binary-layer-privacy-audit",
          target: "dataset:root",
          predicate:
            "Each audited EDF/BDF file was checked with ruleset " +
            `${ruleset}: main header, signal headers, every annotation span of every data ` +
            "record, and file geometry. BrainVision .vmrk and BIDS *_scans.tsv files were read whole. " +
            "Classification ran in memory; only finding codes, counts and hashes were written.",
          evidence: ["evidence:per-file-audit"],
          mitigationStrategies: ["evidence:residual-surfaces"],
          reasoning:
            "The per-file properties record what was inspected and what was found. A pass covers " +
            "only the listed surfaces; the residual surfaces are declared separately.",
        },
      ],
    },
  };
}

export function normalizeBom(bom: Record<string, unknown>): Record<string, unknown> {
  const b = JSON.parse(JSON.stringify(bom));
  delete b.serialNumber;
  delete b.metadata.timestamp;
  for (const t of b.metadata.tools.components) delete t.version;
  return b;
}
