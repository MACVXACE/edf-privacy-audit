// Byte helpers. Every check runs on bytes; text is handled as latin-1 (one char per byte) so that
// ASCII-only regular expressions behave exactly like Python's bytes patterns.

export const enc = new TextEncoder();

export function latin1(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 8192) {
    s += String.fromCharCode.apply(null, Array.from(b.subarray(i, i + 8192)));
  }
  return s;
}

export function fromLatin1(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

export function ascii(s: string): Uint8Array {
  return fromLatin1(s);
}

export function eq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function cmpBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

export function hex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** bytes.strip(chars) */
export function strip(b: Uint8Array, chars: number[] = [0x20]): Uint8Array {
  let a = 0;
  let z = b.length;
  while (a < z && chars.includes(b[a])) a++;
  while (z > a && chars.includes(b[z - 1])) z--;
  return b.subarray(a, z);
}

export function rstrip(b: Uint8Array, chars: number[] = [0x20]): Uint8Array {
  let z = b.length;
  while (z > 0 && chars.includes(b[z - 1])) z--;
  return b.subarray(0, z);
}

export const WS = [0x20, 0x09, 0x0a, 0x0d, 0x0b, 0x0c];

/** bytes.split() with no argument: runs of ASCII whitespace. */
export function splitWs(b: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  let i = 0;
  while (i < b.length) {
    while (i < b.length && WS.includes(b[i])) i++;
    if (i >= b.length) break;
    let j = i;
    while (j < b.length && !WS.includes(b[j])) j++;
    out.push(b.subarray(i, j));
    i = j;
  }
  return out;
}

export function upper(b: Uint8Array): Uint8Array {
  const o = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) o[i] = b[i] >= 0x61 && b[i] <= 0x7a ? b[i] - 32 : b[i];
  return o;
}

export function lower(b: Uint8Array): Uint8Array {
  const o = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) o[i] = b[i] >= 0x41 && b[i] <= 0x5a ? b[i] + 32 : b[i];
  return o;
}

export function indexOf(hay: Uint8Array, needle: number[], from = 0): number {
  outer: for (let i = from; i <= hay.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

export function startsWith(b: Uint8Array, p: Uint8Array): boolean {
  return b.length >= p.length && eq(b.subarray(0, p.length), p);
}

export function concat(parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

const fatal = new TextDecoder("utf-8", { fatal: true });
const lossy = new TextDecoder("utf-8");

export function isUtf8(b: Uint8Array): boolean {
  try {
    fatal.decode(b);
    return true;
  } catch {
    return false;
  }
}

export function utf8(b: Uint8Array): string {
  return lossy.decode(b);
}

/** Python int() of a strict -?[0-9]+ field after stripping spaces, or null. */
export function intField(raw: Uint8Array): number | null {
  const s = latin1(strip(raw));
  return /^-?[0-9]+$/.test(s) ? parseInt(s, 10) : null;
}

/** Key for byte strings in Sets/Maps (latin-1 string is 1:1 with bytes). */
export const key = latin1;
