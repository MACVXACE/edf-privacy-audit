// Ruleset epa-2.1; mirrors src/edf_privacy_audit/rules.py. Patterns are ASCII-only and run on latin-1 strings,
// so each pattern sees exactly the bytes Python's bytes patterns see.
import { latin1, rstrip, splitWs, strip, upper } from "./bytes";

export const RULESET = "epa-2.1";

const PLACEHOLDER_TOKENS = new Set(["X", "XX", "XXX", "XXXX", "0", "00", "NONE", "N/A", "ANON", "ANONYMOUS", "ANONYMIZED"]);
const SPEC_SENTINEL_DATES = new Set(["01.01.85"]);
const TOOL_SENTINEL_DATES = new Set(["01.01.00", "01.01.01", "00.00.00", "xx.xx.xx", "XX.XX.XX", ""]);
export const SAFE_RESERVED = new Set(["", "EDF+C", "EDF+D", "BDF+C", "BDF+D", "24BIT"]);

export const DOB_RE = /^(0[1-9]|[12][0-9]|3[01])-(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)-(19|20)[0-9]{2}$/i;
const STARTDATE_RE = /^([0-9]{2})\.([0-9]{2})\.([0-9]{2}|yy)$/;
export const DATE_LIKE_RE = new RegExp(
  "\\b[0-9]{1,2}-(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)-[0-9]{4}\\b" +
    "|\\b[0-9]{2}\\.[0-9]{2}\\.[0-9]{2}(?:[0-9]{2})?\\b" +
    "|(?<![0-9])(?:19|20)[0-9]{2}-[0-9]{2}-[0-9]{2}(?![0-9])",
  "i",
);
export const VMRK_TIMESTAMP_RE = /New Segment,,[0-9]+,[0-9]+,[0-9]+,(?:19|20)[0-9]{12}/;
const VMRK_COMMENT_RE = /^Mk[0-9]+=Comment,/;
export const ISO_DATE_RE = /(?<![0-9])(?:19|20)[0-9]{2}-[0-9]{2}-[0-9]{2}(?![0-9])/;

export type Severity = "high" | "medium";
// scan code -> [severity, DataBOM code | null, integrity?]
export const CODES: Record<string, [Severity, string | null, boolean]> = {
  PATIENT_ID_NOT_SCRUBBED: ["high", null, false],
  RECORDING_ID_NOT_SCRUBBED: ["high", null, false],
  REAL_STARTDATE: ["high", "plausible_unmasked_startdate", false],
  MALFORMED_STARTDATE: ["medium", "malformed_startdate", false],
  NONSTANDARD_RESERVED: ["medium", "nonstandard_reserved", false],
  NONSTANDARD_SIGNAL_RESERVED: ["medium", "signal_reserved_not_blank", false],
  SIGNAL_HEADER_DATE: ["high", "signal_header_date", false],
  HEADER_NON_ASCII: ["medium", "header_non_ascii", false],
  NON_EMPTY_TAL_ANNOTATIONS: ["high", "tal_free_text_present", false],
  TAL_NON_UTF8: ["high", "tal_non_utf8", false],
  TAL_MALFORMED: ["high", "tal_malformed", true],
  TAL_GARBAGE_AFTER_PADDING: ["high", "tal_malformed", false],
  TIMEKEEPING_TAL_MISSING: ["high", "edfplus_timekeeping_invalid", true],
  NON_MONOTONIC_RECORD_ONSETS: ["high", "edfplus_timekeeping_invalid", true],
  UNKNOWN_VERSION_FIELD: ["high", "unknown_version_field", true],
  HEADER_GEOMETRY_MISMATCH: ["high", "geometry_mismatch", true],
  RECORD_COUNT_MISMATCH: ["high", "geometry_mismatch", true],
  NREC_UNKNOWN: ["medium", "nrec_unknown", true],
};
export const INTEGRITY_CODES = new Set(Object.entries(CODES).filter(([, v]) => v[2]).map(([k]) => k));

function isPlaceholderTokens(toks: Uint8Array[]): boolean {
  return toks.every((t) => PLACEHOLDER_TOKENS.has(latin1(upper(t))));
}

export function classifyPatient(field: Uint8Array): string | null {
  const toks = splitWs(field);
  if (isPlaceholderTokens(toks)) return null;
  if (toks.length >= 3 && toks.slice(0, 4).some((t) => DOB_RE.test(latin1(t)))) return "edfplus_birthdate_present";
  return "non_placeholder_patient_string";
}

export function classifyRecording(field: Uint8Array): string | null {
  const toks = splitWs(field);
  const rest = toks.length && latin1(upper(toks[0])) === "STARTDATE" ? toks.slice(1) : toks;
  if (isPlaceholderTokens(rest)) return null;
  if (toks.slice(0, 3).some((t) => DOB_RE.test(latin1(t)))) return "edfplus_recording_startdate_present";
  return "non_placeholder_recording_provenance";
}

function validDate(y: number, m: number, d: number): boolean {
  if (m < 1 || m > 12 || d < 1) return false;
  const dim = [31, y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return d <= dim[m - 1];
}

export function classifyStartdate(field: Uint8Array): string {
  const sd = latin1(strip(field));
  if (SPEC_SENTINEL_DATES.has(sd)) return "spec_sentinel";
  if (TOOL_SENTINEL_DATES.has(sd)) return "tool_sentinel";
  const m = STARTDATE_RE.exec(sd);
  if (!m) return "malformed";
  const year = m[3] === "yy" ? 2000 : Number(m[3]) >= 85 ? 1900 + Number(m[3]) : 2000 + Number(m[3]);
  if (!validDate(year, Number(m[2]), Number(m[1]))) return "malformed";
  return m[3] === "yy" ? "post_2084" : "plausible";
}

export function reservedOk(field: Uint8Array): boolean {
  return SAFE_RESERVED.has(latin1(rstrip(field)));
}

export function nonAscii(field: Uint8Array): boolean {
  for (const b of field) if (b < 32 || b > 126) return true;
  return false;
}

export function vmrkLineCodes(line: Uint8Array): Set<string> {
  const s = latin1(line);
  const out = new Set<string>();
  if (VMRK_TIMESTAMP_RE.test(s)) out.add("vmrk_embedded_timestamp");
  if (s.startsWith("Mk") && VMRK_COMMENT_RE.test(s)) out.add("vmrk_comment_marker_present");
  return out;
}
