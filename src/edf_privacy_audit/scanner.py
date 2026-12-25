"""Stdlib-only, streaming EDF/EDF+/BDF header and TAL annotation privacy scanner (ruleset ``epa-2.1``).

Reads the main header, the signal headers and only the annotation-signal bytes of each data record (seek +
read), so memory use stays flat for multi-gigabyte recordings. Signal samples are never read by
:func:`scan_file`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

from . import rules
from .layout import MAIN, SIG_FIELDS, Layout, LayoutError, iter_annotation_spans, read_layout
from .tal import compare, is_blank, tokenize

__all__ = ["Finding", "ScanReport", "scan_file", "LayoutError", "load_vocab"]

ANN_LABELS = ("EDF Annotations", "BDF Annotations")  # kept for v2.0 importers
SIG_TEXT_FIELDS = ("label", "transducer", "prefiltering")
MAX_SPANS = 256  # spans kept per finding (span_count holds the total)
MAX_UNIQUE = 65536


@dataclass(frozen=True)
class Finding:
    """One potential privacy leak or integrity problem found in a file.

    Attributes:
        severity: ``"high"`` or ``"medium"``.
        location: Where it was found, e.g. ``"main_header.patient"`` or ``"tal_annotations"``.
        code: Stable machine-readable identifier, e.g. ``"REAL_STARTDATE"``.
        message: Human-readable explanation. Never contains raw header or annotation text.
        sample: Truncated raw text that triggered the finding. It may itself be PHI; use
            ``edf-privacy-audit scan --redact`` to keep it out of logs.
        spans: Up to 256 ``(absolute_offset, length)`` byte ranges of the offending bytes. Offsets are not PHI.
        span_count: Total number of byte ranges (may exceed ``len(spans)``).
    """

    severity: str
    location: str
    code: str
    message: str
    sample: str = ""
    spans: tuple[tuple[int, int], ...] = ()
    span_count: int = 0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["spans"] = [list(s) for s in self.spans]
        return d


@dataclass(frozen=True)
class ScanReport:
    """Result of scanning one EDF/EDF+/BDF file with :func:`scan_file`.

    Attributes:
        path: Path of the scanned file, as given.
        format: ``"EDF"``, ``"BDF"`` or ``"UNKNOWN"`` (version field not recognised).
        is_plus: True for EDF+/BDF+ (reserved field starts with ``EDF+C``/``EDF+D``/``BDF+C``/``BDF+D``).
        n_signals: Number of signals in the header, including annotation signals.
        n_records: Number of complete data records found in the file (the header value if records could
            not be located).
        findings: Potential privacy leaks and integrity problems; empty when the file looks clean.
        coverage: What was inspected (records, annotation bytes, trailing bytes).
        allowlisted: Count of annotation descriptions skipped because they are in the keep-vocabulary.
        ruleset: Rule version, ``"epa-2.1"``.
    """

    path: str
    format: str
    is_plus: bool
    n_signals: int
    n_records: int
    findings: tuple[Finding, ...]
    coverage: dict = field(default_factory=dict)
    allowlisted: int = 0
    ruleset: str = rules.RULESET

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)

    @property
    def incomplete(self) -> bool:
        """True when an integrity finding means some bytes could not be inspected as EDF/BDF."""
        return any(f.code in rules.INTEGRITY_CODES for f in self.findings)

    @property
    def audit_status(self) -> str:
        if self.incomplete:
            return "incomplete"
        return "findings" if self.findings else "clean"

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "format": self.format,
            "is_plus": self.is_plus,
            "n_signals": self.n_signals,
            "n_records": self.n_records,
            "ruleset": self.ruleset,
            "audit_status": self.audit_status,
            "coverage": dict(self.coverage),
            "allowlisted_descriptions": self.allowlisted,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def load_vocab(path: str | Path) -> frozenset[bytes]:
    """Read a keep-vocabulary file: one exact UTF-8 annotation description per line.

    Only the line ending (``\\n`` or ``\\r\\n``) and a leading UTF-8 BOM are removed; no other normalisation
    (no trimming, no case folding, no Unicode normalisation). Empty lines are ignored.

    Raises:
        UnicodeDecodeError: the file is not valid UTF-8.
    """
    raw = Path(path).read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    raw.decode("utf-8")
    out = set()
    for line in raw.split(b"\n"):
        if line.endswith(b"\r"):
            line = line[:-1]
        if line:
            out.add(line)
    return frozenset(out)


def _txt(b: bytes, n: int = 80) -> str:
    return b.decode("latin-1").strip()[:n]


class _Acc:
    """Collects byte spans for one finding code."""

    def __init__(self) -> None:
        self.spans: list[tuple[int, int]] = []
        self.count = 0

    def add(self, off: int, length: int) -> None:
        self.count += 1
        if len(self.spans) < MAX_SPANS:
            self.spans.append((off, length))


def _mspan(name: str) -> tuple[tuple[int, int], ...]:
    return (MAIN[name],)


def _header_findings(L: Layout) -> list[Finding]:
    F: list[Finding] = []
    m = L.main
    if rules.classify_patient(m["patient"]):
        F.append(Finding("high", "main_header.patient", "PATIENT_ID_NOT_SCRUBBED",
                         "Local patient identification field contains non-placeholder tokens.",
                         _txt(m["patient"]), _mspan("patient"), 1))
    rec_cls = rules.classify_recording(m["recording"])
    if rec_cls:
        detail = "Local recording identification field contains non-placeholder tokens."
        if rec_cls == "edfplus_recording_startdate_present":
            detail = "Recording Startdate subfield contains a real date or un-scrubbed tokens."
        F.append(Finding("high", "main_header.recording", "RECORDING_ID_NOT_SCRUBBED", detail,
                         _txt(m["recording"]), _mspan("recording"), 1))
    sd = rules.classify_startdate(m["startdate"])
    if sd in ("plausible", "post_2084"):
        F.append(Finding("high", "main_header.startdate", "REAL_STARTDATE",
                         "Header startdate is not a standard anonymized sentinel (valid calendar date).",
                         _txt(m["startdate"], 8), _mspan("startdate"), 1))
    elif sd == "malformed":
        F.append(Finding("medium", "main_header.startdate", "MALFORMED_STARTDATE",
                         "Header startdate is neither a sentinel nor a valid dd.mm.yy date; it may still encode a date.",
                         _txt(m["startdate"], 8), _mspan("startdate"), 1))
    if not rules.reserved_ok(m["reserved"]):
        F.append(Finding("medium", "main_header.reserved", "NONSTANDARD_RESERVED",
                         "Main header reserved field contains unexpected free text.",
                         _txt(m["reserved"], 44), _mspan("reserved"), 1))

    acc = _Acc()
    for name in ("patient", "recording", "startdate", "starttime", "header_bytes", "reserved",
                 "n_records", "duration", "n_signals"):
        if rules.non_ascii(m[name]):
            acc.add(*MAIN[name])
    if acc.count:
        F.append(Finding("medium", "main_header", "HEADER_NON_ASCII",
                         f"{acc.count} main-header field(s) contain bytes outside printable ASCII 32-126.",
                         "", tuple(acc.spans), acc.count))

    res_idx = [i for i, v in enumerate(L.sig["reserved"]) if v.strip(b" ")]
    if res_idx:
        acc = _Acc()
        for i in res_idx:
            acc.add(*L.sig_field_offset("reserved", i))
        values = list(dict.fromkeys(_txt(L.sig["reserved"][i], 32) for i in res_idx))
        F.append(Finding("medium", "signal_header.reserved", "NONSTANDARD_SIGNAL_RESERVED",
                         f"Per-signal reserved field is not blank in {len(res_idx)} signal(s) "
                         f"(index {', '.join(map(str, res_idx))}).",
                         "; ".join(values)[:160], tuple(acc.spans), acc.count))

    dated = [(name, i) for name in SIG_TEXT_FIELDS for i, v in enumerate(L.sig[name]) if rules.DATE_LIKE_RE.search(v)]
    if dated:
        acc = _Acc()
        for name, i in dated:
            acc.add(*L.sig_field_offset(name, i))
        values = list(dict.fromkeys(_txt(L.sig[name][i]) for name, i in dated))
        F.append(Finding("high", "signal_header.text", "SIGNAL_HEADER_DATE",
                         "Date-like text in signal header field(s): " + ", ".join(f"{n}[{i}]" for n, i in dated) + ".",
                         "; ".join(values)[:160], tuple(acc.spans), acc.count))

    acc = _Acc()
    for i in range(L.ns):
        for name, _w in SIG_FIELDS:
            if rules.non_ascii(L.sig[name][i]):
                acc.add(*L.sig_field_offset(name, i))
    if acc.count:
        F.append(Finding("medium", "signal_header", "HEADER_NON_ASCII",
                         f"{acc.count} signal-header field(s) contain bytes outside printable ASCII 32-126.",
                         "", tuple(sorted(acc.spans)), acc.count))
    return F


_INTEGRITY_SPANS = {
    "UNKNOWN_VERSION_FIELD": ("main_header.version", (0, 8)),
    "HEADER_GEOMETRY_MISMATCH": ("geometry", (184, 8)),
    "RECORD_COUNT_MISMATCH": ("geometry", (236, 8)),
    "NREC_UNKNOWN": ("geometry", (236, 8)),
}


def _integrity_findings(L: Layout) -> list[Finding]:
    out = []
    for code, detail in L.integrity:
        loc, span = _INTEGRITY_SPANS[code]
        out.append(Finding(rules.CODES[code][0], loc, code,
                           detail + " Bytes that cannot be located as EDF/BDF records were not inspected.",
                           "", (span,), 1))
    return out


def scan_layout(
    f, L: Layout, keep_vocab: Iterable[bytes] = (), *, collect_onsets: bool = False
) -> tuple[list[Finding], dict, int, list[bytes]]:
    """Run every epa-2.1 check on an open file. Returns findings, coverage, allowlisted count and, with
    ``collect_onsets``, the timekeeping onset bytes of each complete record (EDF+/BDF+ only; used by the scrub
    verifier). Without it memory use does not grow with the number of records."""
    vocab = frozenset(keep_vocab)
    findings = _integrity_findings(L) + _header_findings(L)

    free, non_utf8, malformed, garbage, tk_missing, nonmono = (_Acc() for _ in range(6))
    unique: dict[bytes, None] = {}
    n_free = 0
    allowlisted = 0
    ann_bytes = 0
    onsets: list[bytes] = []
    prev: bytes | None = None
    partial = False

    def text(off: int, d: bytes) -> None:
        nonlocal n_free, allowlisted
        if is_blank(d):
            return
        if d in vocab:
            allowlisted += 1
            return
        n_free += 1
        free.add(off, len(d))
        if len(unique) < MAX_UNIQUE:
            unique.setdefault(d, None)
        try:
            d.decode("utf-8")
        except UnicodeDecodeError:
            non_utf8.add(off, len(d))

    for r, k, _sig, off, data in iter_annotation_spans(f, L):
        ann_bytes += len(data)
        complete = r < L.nrec_complete
        partial = partial or not complete
        p = tokenize(data)
        if p.malformed:
            malformed.add(off, len(data))
        if p.garbage_after_padding:
            garbage.add(off, len(data))
        items: list[tuple[int, bytes]] = []
        for j, t in enumerate(p.tals):
            for di, (d, o) in enumerate(zip(t.descs, t.desc_offsets)):
                if k == 0 and j == 0 and di == 0 and d == b"" and t.start == 0:
                    continue  # the timekeeping annotation itself
                items.append((o, d))
        items.extend(p.loose)
        items.sort(key=lambda x: x[0])
        for o, d in items:
            text(off + o, d)
        if L.is_plus and k == 0 and complete:
            t0 = p.tals[0] if p.tals else None
            if t0 is not None and t0.start == 0 and t0.descs and t0.descs[0] == b"":
                if prev is not None and compare(t0.onset, prev) <= 0:
                    nonmono.add(off, len(t0.onset))
                if collect_onsets:
                    onsets.append(t0.onset)
                prev = t0.onset
            else:
                tk_missing.add(off, min(len(data), 32))

    if malformed.count:
        findings.append(Finding("high", "tal_annotations", "TAL_MALFORMED",
                                f"{malformed.count} annotation span(s) do not follow the TAL grammar; their text is "
                                "treated as free text.", "", tuple(malformed.spans), malformed.count))
    if garbage.count:
        findings.append(Finding("high", "tal_annotations", "TAL_GARBAGE_AFTER_PADDING",
                                f"{garbage.count} annotation span(s) carry non-zero bytes after the zero padding.",
                                "", tuple(garbage.spans), garbage.count))
    if tk_missing.count:
        findings.append(Finding("high", "tal_annotations", "TIMEKEEPING_TAL_MISSING",
                                f"{tk_missing.count} EDF+/BDF+ data record(s) do not start with a timekeeping TAL "
                                "(onset + empty annotation).", "", tuple(tk_missing.spans), tk_missing.count))
    if nonmono.count:
        findings.append(Finding("high", "tal_annotations", "NON_MONOTONIC_RECORD_ONSETS",
                                f"{nonmono.count} data record onset(s) are not later than the previous record's.",
                                "", tuple(nonmono.spans), nonmono.count))
    if n_free:
        texts = [d.decode("utf-8", errors="replace").strip() for d in unique]
        preview = "; ".join(texts[:5])
        if len(texts) > 5:
            preview += f" (+{len(texts) - 5} more)"
        n_unique = f"{len(unique)}+" if len(unique) >= MAX_UNIQUE else str(len(unique))
        msg = (f"Found {n_free} non-empty annotation(s) ({n_unique} unique) in EDF/BDF Annotations channel; "
               "inspect for clinical free-text PHI.")
        if allowlisted:
            msg += f" {allowlisted} allowlisted description(s) were not counted."
        findings.append(Finding("high", "tal_annotations", "NON_EMPTY_TAL_ANNOTATIONS", msg, preview[:160],
                                tuple(free.spans), free.count))
    if non_utf8.count:
        findings.append(Finding("high", "tal_annotations", "TAL_NON_UTF8",
                                f"{non_utf8.count} annotation(s) are not valid UTF-8 (EDF+ requires UTF-8).",
                                "", tuple(non_utf8.spans), non_utf8.count))

    coverage = {
        "header_bytes_scanned": 256 * (L.ns + 1),
        "records_declared": L.nrec_declared,
        "records_scanned": L.nrec_complete if L.scannable else 0,
        "partial_record_scanned": partial,
        "annotation_signals": len(L.ann_signals),
        "annotation_bytes_scanned": ann_bytes,
        "trailing_bytes": L.trailing_bytes,
        "file_bytes": L.file_size,
    }
    return findings, coverage, allowlisted, onsets


def scan_file(path: str | Path, *, keep_vocab: Iterable[bytes] | None = None) -> ScanReport:
    """Scan one EDF/EDF+/BDF file for identifying text left in its headers or annotations.

    Checks the main header (patient, recording, startdate, reserved, non-ASCII bytes), the signal headers
    (non-blank per-signal reserved field; date-like text in label, transducer or prefiltering; non-ASCII
    bytes), every TAL annotation in every ``EDF Annotations``/``BDF Annotations`` signal of every data record,
    and the file's geometry (version field, header size, record count vs file length, EDF+ timekeeping).
    The file is streamed and never modified. Signal samples are not read. ``starttime`` is not flagged.

    Args:
        path: Path to a ``.edf`` or ``.bdf`` file.
        keep_vocab: Exact annotation descriptions (UTF-8 bytes) that are not counted as free text.

    Returns:
        A :class:`ScanReport`; ``report.has_findings`` is False when nothing was flagged.

    Raises:
        OSError: The file cannot be read.
        ValueError: (:class:`LayoutError`) the header is truncated or its numeric fields cannot be parsed.
    """
    p = Path(path)
    with p.open("rb") as f:
        L = read_layout(f)
        findings, coverage, allowlisted, _ = scan_layout(f, L, keep_vocab or ())
    return ScanReport(
        path=str(p),
        format=L.format,
        is_plus=L.is_plus,
        n_signals=L.ns,
        n_records=L.nrec_complete if L.scannable else L.nrec_declared,
        findings=tuple(findings),
        coverage=coverage,
        allowlisted=allowlisted,
    )
