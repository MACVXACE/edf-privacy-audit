// Streaming EDF/BDF header and geometry parser; mirrors src/edf_privacy_audit/layout.py.
import { eq, fromLatin1, hex, intField, latin1, rstrip, startsWith, strip } from "./bytes";
import type { ByteSource } from "./source";

export const EDF_VERSION = fromLatin1("0       ");
export const BDF_VERSION = fromLatin1("\xffBIOSEMI");
const ANN_LABELS = ["EDF Annotations", "BDF Annotations"];
const PLUS_MARKERS = ["EDF+C", "EDF+D", "BDF+C", "BDF+D"];
export const SIG_FIELDS: [string, number][] = [
  ["label", 16], ["transducer", 80], ["physdim", 8], ["physmin", 8], ["physmax", 8],
  ["digmin", 8], ["digmax", 8], ["prefiltering", 80], ["n_samples", 8], ["reserved", 32],
];
export const MAIN_FIELDS: [string, number, number][] = [
  ["version", 0, 8], ["patient", 8, 80], ["recording", 88, 80], ["startdate", 168, 8], ["starttime", 176, 8],
  ["header_bytes", 184, 8], ["reserved", 192, 44], ["n_records", 236, 8], ["duration", 244, 8], ["n_signals", 252, 4],
];
export const MAIN: Record<string, [number, number]> = Object.fromEntries(MAIN_FIELDS.map(([n, o, w]) => [n, [o, w]]));
export const WINDOW = 4 * 1024 * 1024;

export class LayoutError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = "LayoutError";
  }
}

export interface Span { offset: number; length: number; signal: number }

export interface Layout {
  fileSize: number;
  version: Uint8Array;
  format: "EDF" | "BDF" | "UNKNOWN";
  bps: number;
  isPlus: boolean;
  plusKind: string;
  ns: number;
  hb: number;
  nrecDeclared: number;
  main: Record<string, Uint8Array>;
  sig: Record<string, Uint8Array[]>;
  nsamp: number[];
  recSize: number;
  spans: Span[];
  annSignals: number[];
  nrecComplete: number;
  trailingBytes: number;
  integrity: [string, string][];
  scannable: boolean;
}

export function sigFieldOffset(L: Layout, name: string, i: number): [number, number] {
  let off = 256;
  for (const [f, w] of SIG_FIELDS) {
    if (f === name) return [off + i * w, w];
    off += w * L.ns;
  }
  throw new Error(name);
}

export function recordOffset(L: Layout, r: number): number {
  return L.hb + r * L.recSize;
}

async function readExact(src: ByteSource, off: number, len: number): Promise<Uint8Array> {
  const b = await src.read(off, len);
  if (b.length !== len) throw new LayoutError(`Short read at offset ${off} (${b.length} of ${len} bytes).`);
  return b;
}

function int(raw: Uint8Array, name: string): number {
  const v = intField(raw);
  if (v === null) throw new LayoutError(`Header field '${name}' is not a plain integer.`);
  return v;
}

export async function readLayout(src: ByteSource): Promise<Layout> {
  const size = src.size;
  if (size < 256) throw new LayoutError(`File too small (${size} bytes) to contain a 256-byte EDF/BDF header.`);
  const h = await readExact(src, 0, 256);
  const main: Record<string, Uint8Array> = {};
  for (const [n, o, w] of MAIN_FIELDS) main[n] = h.slice(o, o + w);
  const integrity: [string, string][] = [];
  let format: Layout["format"];
  let bps: number;
  if (eq(main.version, EDF_VERSION)) [format, bps] = ["EDF", 2];
  else if (eq(main.version, BDF_VERSION)) [format, bps] = ["BDF", 3];
  else {
    [format, bps] = ["UNKNOWN", 0];
    integrity.push(["UNKNOWN_VERSION_FIELD", "Version field is neither '0' + 7 spaces nor 0xFF 'BIOSEMI'."]);
  }
  const ns = int(main.n_signals, "n_signals");
  const hb = int(main.header_bytes, "header_bytes");
  const nrec = int(main.n_records, "n_records");
  if (ns < 1) throw new LayoutError(`Number of signals must be at least 1 (got ${ns}).`);
  if (size < 256 * (ns + 1)) throw new LayoutError(`File (${size} bytes) is shorter than its ${ns} signal headers.`);
  const raw = await readExact(src, 256, 256 * ns);
  const sig: Record<string, Uint8Array[]> = {};
  let off = 0;
  for (const [n, w] of SIG_FIELDS) {
    sig[n] = [];
    for (let i = 0; i < ns; i++) sig[n].push(raw.slice(off + w * i, off + w * (i + 1)));
    off += w * ns;
  }
  const nsamp = sig.n_samples.map((x) => int(x, "n_samples"));
  if (nsamp.some((n) => n < 1)) throw new LayoutError("Every signal must have at least 1 sample per data record.");
  const reserved = rstrip(main.reserved);
  const plus = PLUS_MARKERS.find((m) => startsWith(reserved, fromLatin1(m))) ?? null;
  const recSize = bps * nsamp.reduce((a, b) => a + b, 0);
  const spans: Span[] = [];
  let o = 0;
  nsamp.forEach((n, i) => {
    spans.push({ offset: o, length: bps * n, signal: i });
    o += bps * n;
  });
  const labels = sig.label.map((x) => latin1(strip(x)));
  const annSignals = labels.flatMap((l, i) => (ANN_LABELS.includes(l) ? [i] : []));
  const L: Layout = {
    fileSize: size, version: main.version, format, bps, isPlus: plus !== null, plusKind: plus ? plus.slice(-1) : "",
    ns, hb, nrecDeclared: nrec, main, sig, nsamp, recSize, spans, annSignals, nrecComplete: 0, trailingBytes: 0,
    integrity, scannable: false,
  };
  if (hb !== 256 * (ns + 1)) {
    integrity.push(["HEADER_GEOMETRY_MISMATCH", `Header bytes field is ${hb}; 256 x (ns + 1) = ${256 * (ns + 1)}.`]);
  }
  L.scannable = bps > 0 && hb === 256 * (ns + 1) && recSize > 0;
  if (!L.scannable) return L;
  const body = size - hb;
  L.nrecComplete = Math.floor(body / recSize);
  L.trailingBytes = body % recSize;
  if (nrec === -1) {
    integrity.push(["NREC_UNKNOWN", "n_records is -1 (allowed only while recording); count derived from length."]);
    if (L.trailingBytes) integrity.push(["RECORD_COUNT_MISMATCH", `${L.trailingBytes} trailing bytes after the last complete record.`]);
  } else if (nrec < -1 || nrec !== L.nrecComplete || L.trailingBytes) {
    integrity.push(["RECORD_COUNT_MISMATCH",
      `Header declares ${nrec} record(s); the file holds ${L.nrecComplete} complete record(s) and ${L.trailingBytes} trailing byte(s).`]);
  }
  return L;
}

export interface AnnSpan { record: number; k: number; signal: number; offset: number; data: Uint8Array }

export async function* iterAnnotationSpans(src: ByteSource, L: Layout): AsyncGenerator<AnnSpan> {
  if (!L.scannable || !L.annSignals.length) return;
  const ann = L.annSignals.map((i) => L.spans[i]);
  for (let r = 0; r < L.nrecComplete; r++) {
    const base = recordOffset(L, r);
    for (let k = 0; k < ann.length; k++) {
      const sp = ann[k];
      yield { record: r, k, signal: sp.signal, offset: base + sp.offset, data: await readExact(src, base + sp.offset, sp.length) };
    }
  }
  if (L.trailingBytes) {
    const r = L.nrecComplete;
    const base = recordOffset(L, r);
    for (let k = 0; k < ann.length; k++) {
      const sp = ann[k];
      const avail = Math.min(sp.length, L.trailingBytes - sp.offset);
      if (avail > 0) yield { record: r, k, signal: sp.signal, offset: base + sp.offset, data: await readExact(src, base + sp.offset, avail) };
    }
  }
}

export function geometry(L: Layout): unknown {
  return {
    file_size: L.fileSize, version: hex(L.version), ns: L.ns, hb: L.hb, nrec_declared: L.nrecDeclared,
    nrec_complete: L.nrecComplete, rec_size: L.recSize, labels: L.sig.label.map(hex), nsamp: L.nsamp,
    duration: hex(L.main.duration), plus_kind: L.plusKind,
  };
}
