// Byte-level TAL tokenizer and serializer; mirrors src/edf_privacy_audit/tal.py line for line.
import { WS, concat, indexOf } from "./bytes";

export interface Tal {
  onset: Uint8Array;
  duration: Uint8Array | null;
  descs: Uint8Array[];
  start: number;
  descOffsets: number[];
}

export interface TalParse {
  tals: Tal[];
  malformed: boolean;
  garbageAfterPadding: boolean;
  loose: [number, Uint8Array][];
}

const ONSET_RE = /^[+-][0-9]+(?:\.[0-9]+)?$/;
const DURATION_RE = /^[0-9]+(?:\.[0-9]+)?$/;

function s(b: Uint8Array): string {
  let r = "";
  for (const x of b) r += String.fromCharCode(x);
  return r;
}

export function isBlank(d: Uint8Array): boolean {
  for (const x of d) if (!WS.includes(x)) return false;
  return true;
}

function splitDescs(body: Uint8Array, base: number): [Uint8Array[], number[]] {
  const parts: Uint8Array[] = [];
  const offs: number[] = [];
  let p = 0;
  for (;;) {
    const q = body.indexOf(0x14, p);
    if (q < 0) {
      parts.push(body.subarray(p));
      offs.push(base + p);
      return [parts, offs];
    }
    parts.push(body.subarray(p, q));
    offs.push(base + p);
    p = q + 1;
  }
}

function rstripNul(b: Uint8Array): Uint8Array {
  let z = b.length;
  while (z > 0 && b[z - 1] === 0) z--;
  return b.subarray(0, z);
}

export function tokenize(span: Uint8Array): TalParse {
  const res: TalParse = { tals: [], malformed: false, garbageAfterPadding: false, loose: [] };
  const n = span.length;
  let p = 0;
  while (p < n && span[p] !== 0) {
    const e = indexOf(span, [0x14, 0x00], p);
    if (e < 0) {
      res.malformed = true;
      const body = rstripNul(span.subarray(p));
      const [ds, os] = splitDescs(body, p);
      ds.forEach((d, i) => {
        if (!isBlank(d)) res.loose.push([os[i], d]);
      });
      return res;
    }
    const tal = span.subarray(p, e + 1);
    const t = tal.indexOf(0x14);
    const stamp = tal.subarray(0, t);
    const k = stamp.indexOf(0x15);
    const onset = k < 0 ? stamp : stamp.subarray(0, k);
    const dur = k < 0 ? null : stamp.subarray(k + 1);
    const [descs, offs] = tal.length > t + 1 ? splitDescs(tal.subarray(t + 1, tal.length - 1), p + t + 1) : [[], []];
    const ok = ONSET_RE.test(s(onset)) && (dur === null || DURATION_RE.test(s(dur))) && tal.indexOf(0x00) < 0;
    if (!ok) {
      res.malformed = true;
      descs.forEach((d, i) => {
        if (!isBlank(d)) res.loose.push([offs[i], d]);
      });
      if (!ONSET_RE.test(s(onset)) && !isBlank(stamp)) res.loose.push([p, stamp]);
    } else {
      res.tals.push({ onset, duration: dur, descs, start: p, descOffsets: offs });
    }
    p = e + 2;
  }
  let garbage = false;
  for (let i = p; i < n; i++) if (span[i] !== 0) garbage = true;
  if (garbage) {
    res.garbageAfterPadding = true;
    let q = p;
    while (q < n) {
      if (span[q] === 0) {
        q++;
        continue;
      }
      let z = span.indexOf(0x00, q);
      z = z < 0 ? n : z;
      const [ds, os] = splitDescs(span.subarray(q, z), q);
      ds.forEach((d, i) => {
        if (!isBlank(d)) res.loose.push([os[i], d]);
      });
      q = z;
    }
  }
  return res;
}

export function serialize(tals: [Uint8Array, Uint8Array | null, Uint8Array[]][]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const [onset, dur, descs] of tals) {
    parts.push(onset);
    if (dur !== null) parts.push(Uint8Array.of(0x15), dur);
    parts.push(Uint8Array.of(0x14));
    for (const d of descs) parts.push(d, Uint8Array.of(0x14));
    parts.push(Uint8Array.of(0x00));
  }
  return concat(parts);
}

function decKey(onset: Uint8Array): [number, string, string] {
  const str = s(onset);
  const neg = str[0] === "-";
  const body = str.slice(1);
  const dot = body.indexOf(".");
  const ip = dot < 0 ? body : body.slice(0, dot);
  const fp = dot < 0 ? "" : body.slice(dot + 1);
  return [neg ? -1 : 1, ip.replace(/^0+/, "") || "0", fp.replace(/0+$/, "")];
}

/** Exact decimal comparison of two onset byte strings (-1, 0, 1). */
export function compare(a: Uint8Array, b: Uint8Array): number {
  let [sa, ia, fa] = decKey(a);
  let [sb, ib, fb] = decKey(b);
  if (ia === "0" && !fa) sa = 1;
  if (ib === "0" && !fb) sb = 1;
  if (sa !== sb) return sa < sb ? -1 : 1;
  let mag: number;
  if (ia.length !== ib.length) mag = ia.length < ib.length ? -1 : 1;
  else if (ia !== ib) mag = ia < ib ? -1 : 1;
  else {
    const w = Math.max(fa.length, fb.length);
    const xa = fa.padEnd(w, "0");
    const xb = fb.padEnd(w, "0");
    mag = xa === xb ? 0 : xa < xb ? -1 : 1;
  }
  return mag * sa;
}
