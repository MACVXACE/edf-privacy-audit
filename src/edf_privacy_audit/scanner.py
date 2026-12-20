"""Stdlib-only EDF/EDF+/BDF header and TAL annotation privacy scanner."""

from __future__ import annotations

import datetime
import re
from dataclasses import asdict, dataclass
from pathlib import Path

SIG_FIELDS = (
    ("label", 16),
    ("transducer", 80),
    ("physdim", 8),
    ("physmin", 8),
    ("physmax", 8),
    ("digmin", 8),
    ("digmax", 8),
    ("prefiltering", 80),
    ("n_samples", 8),
    ("reserved", 32),
)
ANN_LABELS = ("EDF Annotations", "BDF Annotations")
SAFE_PLACEHOLDER_TOKENS = {"x", "xx", "xxx", "xxxx", "0", "00", "anonymized", "anonymous", "none", "n/a"}
SAFE_STARTDATES = {"01.01.85", "01.01.00", "00.00.00", "xx.xx.xx", "XX.XX.XX", ""}
SAFE_RESERVED = {"", "EDF+C", "EDF+D", "24BIT"}
MONTHS = {"JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"}
SIG_TEXT_FIELDS = ("label", "transducer", "prefiltering")
DATE_LIKE_RE = re.compile(
    r"\b\d{1,2}-(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)-\d{4}\b"  # EDF+ 14-MAY-1989
    r"|\b\d{2}\.\d{2}\.\d{2}(?:\d{2})?\b"  # 12.11.24 / 12.11.2024
    r"|\b(?:19|20)\d{2}-\d{2}-\d{2}\b",  # ISO 2024-11-12
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    """One potential privacy leak found in a file.

    Attributes:
        severity: ``"high"`` or ``"medium"``.
        location: Where the text was found, e.g. ``"main_header.patient"`` or ``"tal_annotations"``.
        code: Stable machine-readable identifier, e.g. ``"REAL_STARTDATE"``.
        message: Human-readable explanation. Never contains raw header or annotation text.
        sample: Truncated raw text that triggered the finding. It may itself be PHI; use
            ``edf-privacy-audit scan --redact`` to keep it out of logs.
    """

    severity: str
    location: str
    code: str
    message: str
    sample: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class ScanReport:
    """Result of scanning one EDF/EDF+/BDF file with :func:`scan_file`.

    Attributes:
        path: Path of the scanned file, as given.
        format: ``"EDF"`` or ``"BDF"``.
        is_plus: True for EDF+/BDF+ (reserved field starts with ``EDF+C``/``EDF+D``/``BDF+C``/``BDF+D``).
        n_signals: Number of signals in the header, including annotation signals.
        n_records: Number of complete data records present in the file.
        findings: Potential privacy leaks; empty when the file looks clean.
    """

    path: str
    format: str
    is_plus: bool
    n_signals: int
    n_records: int
    findings: tuple[Finding, ...]

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "format": self.format,
            "is_plus": self.is_plus,
            "n_signals": self.n_signals,
            "n_records": self.n_records,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _is_scrubbed_tokens(value: str, ignore_prefix: str | None = None) -> bool:
    tokens = [t for t in value.strip().split() if t]
    if ignore_prefix and tokens and tokens[0].lower() == ignore_prefix.lower():
        tokens = tokens[1:]
    if not tokens:
        return True
    return all(t.lower() in SAFE_PLACEHOLDER_TOKENS for t in tokens)


def _parse_layout(b: bytes) -> dict:
    if len(b) < 256:
        raise ValueError(f"File too small ({len(b)} bytes) to contain a 256-byte EDF/BDF header.")
    try:
        ns = int(b[252:256].decode("latin-1").strip())
        hb = int(b[184:192].decode("latin-1").strip())
        nrec_raw = int(b[236:244].decode("latin-1").strip())
    except ValueError as exc:
        raise ValueError("Unparseable numeric fields in 256-byte EDF/BDF main header.") from exc

    if ns < 0 or hb < 256 * (ns + 1) or len(b) < hb:
        raise ValueError(f"Invalid header geometry (header_bytes={hb}, n_signals={ns}, file_bytes={len(b)}).")

    bps = 3 if b[0] == 0xFF else 2
    fields: dict[str, list[str]] = {}
    off = 256
    for name, width in SIG_FIELDS:
        fields[name] = [b[off + width * i : off + width * (i + 1)].decode("latin-1").strip() for i in range(ns)]
        off += width * ns

    try:
        nsamp = [int(x) for x in fields["n_samples"]]
    except ValueError as exc:
        raise ValueError("Unparseable n_samples in signal header.") from exc

    rec_size = sum(nsamp) * bps
    available_records = (len(b) - hb) // rec_size if rec_size > 0 else 0
    nrec = available_records if nrec_raw < 0 else min(nrec_raw, available_records)

    reserved = b[192:236].decode("latin-1").rstrip()
    return {
        "format": "BDF" if bps == 3 else "EDF",
        "is_plus": reserved.startswith(("EDF+C", "EDF+D", "BDF+C", "BDF+D")),
        "ns": ns,
        "hb": hb,
        "nrec": nrec,
        "bps": bps,
        "labels": fields["label"],
        "sig_text": {name: fields[name] for name in (*SIG_TEXT_FIELDS, "reserved")},
        "nsamp": nsamp,
        "rec_size": rec_size,
        "patient": b[8:88].decode("latin-1").rstrip(),
        "recording": b[88:168].decode("latin-1").rstrip(),
        "startdate": b[168:176].decode("latin-1").strip(),
        "starttime": b[176:184].decode("latin-1").strip(),
        "reserved": reserved,
    }


def _extract_tal_descriptions(b: bytes, layout: dict) -> list[tuple[int, str]]:
    """Return list of (record_index, non_empty_annotation_text) from TAL channels."""
    out: list[tuple[int, str]] = []
    if not layout["rec_size"]:
        return out
    for r in range(layout["nrec"]):
        base = layout["hb"] + r * layout["rec_size"]
        offset = 0
        for label, ns in zip(layout["labels"], layout["nsamp"]):
            byte_len = ns * layout["bps"]
            if label in ANN_LABELS:
                chunk = b[base + offset : base + offset + byte_len]
                for tal in chunk.split(b"\x00"):
                    if not tal or b"\x14" not in tal:
                        continue
                    parts = tal.split(b"\x14")
                    for desc_bytes in parts[1:]:
                        text = desc_bytes.decode("utf-8", errors="replace").strip()
                        if text:
                            out.append((r, text))
            offset += byte_len
    return out


def scan_file(path: str | Path) -> ScanReport:
    """Scan one EDF/EDF+/BDF file for identifying text left in its header or annotations.

    Checks the main header (patient, recording, startdate, reserved), the signal headers
    (blank per-signal reserved field; date-like text in label, transducer or prefiltering)
    and every TAL annotation in ``EDF Annotations``/``BDF Annotations`` signals. The file is
    read into memory and never modified. Signal samples are not inspected.

    Args:
        path: Path to a ``.edf`` or ``.bdf`` file.

    Returns:
        A :class:`ScanReport`; ``report.has_findings`` is False when nothing was flagged.

    Raises:
        OSError: The file cannot be read.
        ValueError: The header is truncated or cannot be parsed as EDF/BDF.
    """
    p = Path(path)
    raw = p.read_bytes()
    L = _parse_layout(raw)
    findings: list[Finding] = []

    patient = L["patient"]
    if not _is_scrubbed_tokens(patient):
        findings.append(
            Finding(
                severity="high",
                location="main_header.patient",
                code="PATIENT_ID_NOT_SCRUBBED",
                message="Local patient identification field contains non-placeholder tokens.",
                sample=patient[:80],
            )
        )

    recording = L["recording"]
    if not _is_scrubbed_tokens(recording, ignore_prefix="Startdate"):
        tokens = recording.split()
        detail = "Local recording identification field contains non-placeholder tokens."
        if len(tokens) >= 2 and tokens[0] == "Startdate":
            m = re.fullmatch(r"(\d\d)-([A-Z]{3})-(\d{4})", tokens[1])
            if m and m.group(2) in MONTHS and tokens[1] != "01-JAN-1985":
                detail = "Recording Startdate subfield contains a real date or un-scrubbed tokens."
        findings.append(
            Finding(
                severity="high",
                location="main_header.recording",
                code="RECORDING_ID_NOT_SCRUBBED",
                message=detail,
                sample=recording[:80],
            )
        )

    sd = L["startdate"]
    if sd not in SAFE_STARTDATES:
        m = re.fullmatch(r"(\d\d)\.(\d\d)\.(\d\d)", sd)
        parsed = ""
        if m:
            d, mo, yy = map(int, m.groups())
            year = 1900 + yy if yy >= 85 else 2000 + yy
            try:
                datetime.date(year, mo, d)
                parsed = " (valid calendar date)"
            except ValueError:
                parsed = " (invalid calendar date)"
        findings.append(
            Finding(
                severity="high",
                location="main_header.startdate",
                code="REAL_STARTDATE",
                message=f"Header startdate is not a standard anonymized sentinel{parsed}.",
                sample=sd,
            )
        )

    if L["reserved"] not in SAFE_RESERVED and not L["reserved"].startswith(("EDF+C", "EDF+D", "BDF+C", "BDF+D")):
        findings.append(
            Finding(
                severity="medium",
                location="main_header.reserved",
                code="NONSTANDARD_RESERVED",
                message="Main header reserved field contains unexpected free text.",
                sample=L["reserved"][:44],
            )
        )

    sig = L["sig_text"]
    reserved_idx = [i for i, v in enumerate(sig["reserved"]) if v]
    if reserved_idx:
        values = list(dict.fromkeys(sig["reserved"][i] for i in reserved_idx))
        findings.append(
            Finding(
                severity="medium",
                location="signal_header.reserved",
                code="NONSTANDARD_SIGNAL_RESERVED",
                message=(
                    f"Per-signal reserved field is not blank in {len(reserved_idx)} signal(s) "
                    f"(index {', '.join(map(str, reserved_idx))})."
                ),
                sample="; ".join(values)[:160],
            )
        )

    dated = [
        (name, i, v)
        for name in SIG_TEXT_FIELDS
        for i, v in enumerate(sig[name])
        if DATE_LIKE_RE.search(v)
    ]
    if dated:
        values = list(dict.fromkeys(v for _, _, v in dated))
        findings.append(
            Finding(
                severity="high",
                location="signal_header.text",
                code="SIGNAL_HEADER_DATE",
                message=(
                    "Date-like text in signal header field(s): "
                    + ", ".join(f"{name}[{i}]" for name, i, _ in dated)
                    + "."
                ),
                sample="; ".join(values)[:160],
            )
        )

    tal_entries = _extract_tal_descriptions(raw, L)
    if tal_entries:
        unique_texts = list(dict.fromkeys(text for _, text in tal_entries))
        preview = "; ".join(unique_texts[:5])
        if len(unique_texts) > 5:
            preview += f" (+{len(unique_texts) - 5} more)"
        findings.append(
            Finding(
                severity="high",
                location="tal_annotations",
                code="NON_EMPTY_TAL_ANNOTATIONS",
                message=(
                    f"Found {len(tal_entries)} non-empty annotation(s) ({len(unique_texts)} unique) in "
                    "EDF/BDF Annotations channel; inspect for clinical free-text PHI."
                ),
                sample=preview[:160],
            )
        )

    return ScanReport(
        path=str(p),
        format=L["format"],
        is_plus=L["is_plus"],
        n_signals=L["ns"],
        n_records=L["nrec"],
        findings=tuple(findings),
    )
