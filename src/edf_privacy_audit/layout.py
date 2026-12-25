"""Streaming EDF/EDF+/BDF/BDF+ header and geometry parser.

Reads the 256-byte main header and the ``256 x ns`` signal headers, checks the geometry against the
file length, and yields byte spans of annotation signals record by record with seek + read, so memory
use does not grow with file size. Stdlib only.

Byte map (EDF spec; BDF identical except the version field and 3-byte samples)::

    0-7 version | 8-87 patient | 88-167 recording | 168-175 startdate | 176-183 starttime
    184-191 header bytes | 192-235 reserved | 236-243 n_records | 244-251 duration | 252-255 ns
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator

EDF_VERSION = b"0       "
BDF_VERSION = b"\xffBIOSEMI"
ANN_LABELS = (b"EDF Annotations", b"BDF Annotations")
PLUS_MARKERS = (b"EDF+C", b"EDF+D", b"BDF+C", b"BDF+D")

# (name, width) of the ten signal-header fields, in file order.
SIG_FIELDS: tuple[tuple[str, int], ...] = (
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
# (name, offset, width) of the main-header fields.
MAIN_FIELDS: tuple[tuple[str, int, int], ...] = (
    ("version", 0, 8),
    ("patient", 8, 80),
    ("recording", 88, 80),
    ("startdate", 168, 8),
    ("starttime", 176, 8),
    ("header_bytes", 184, 8),
    ("reserved", 192, 44),
    ("n_records", 236, 8),
    ("duration", 244, 8),
    ("n_signals", 252, 4),
)
MAIN = {name: (off, w) for name, off, w in MAIN_FIELDS}

INT_RE = re.compile(rb"-?[0-9]+")
#: Largest read issued in one call when hashing or copying (bytes).
WINDOW = 4 * 1024 * 1024


class LayoutError(ValueError):
    """The file cannot be parsed as EDF/BDF at all (CLI exit code 2)."""


@dataclass(frozen=True)
class Span:
    """A byte range inside one data record."""

    offset: int  # offset within the record
    length: int
    signal: int  # signal index


@dataclass
class Layout:
    """Geometry of one EDF/BDF file. All offsets are absolute file offsets unless noted."""

    file_size: int
    version: bytes
    format: str  # "EDF", "BDF" or "UNKNOWN"
    bps: int  # bytes per sample (2, 3, or 0 when the version field is unknown)
    is_plus: bool
    plus_kind: str  # "C", "D" or ""
    ns: int
    hb_declared: int
    nrec_declared: int
    main: dict[str, bytes]
    sig: dict[str, list[bytes]]
    nsamp: list[int]
    rec_size: int
    spans: list[Span]
    ann_signals: list[int]
    nrec_complete: int = 0
    trailing_bytes: int = 0
    integrity: list[tuple[str, str]] = field(default_factory=list)  # (code, detail)

    @property
    def hb(self) -> int:
        return self.hb_declared

    @property
    def scannable(self) -> bool:
        """True when data records can be located (known version and consistent header size)."""
        return self.bps > 0 and self.hb_declared == 256 * (self.ns + 1) and self.rec_size > 0

    def record_offset(self, r: int) -> int:
        return self.hb_declared + r * self.rec_size

    def labels(self) -> list[bytes]:
        return [x.strip(b" ") for x in self.sig["label"]]

    def sig_field_offset(self, name: str, i: int) -> tuple[int, int]:
        off = 256
        for fname, w in SIG_FIELDS:
            if fname == name:
                return off + i * w, w
            off += w * self.ns
        raise KeyError(name)

    def geometry(self) -> dict:
        """Fields that a scrub must never change."""
        return {
            "file_size": self.file_size,
            "version": self.version.hex(),
            "ns": self.ns,
            "hb": self.hb_declared,
            "nrec_declared": self.nrec_declared,
            "nrec_complete": self.nrec_complete,
            "rec_size": self.rec_size,
            "labels": [x.hex() for x in self.sig["label"]],
            "nsamp": self.nsamp,
            "duration": self.main["duration"].hex(),
            "plus_kind": self.plus_kind,
        }


def _int_field(raw: bytes, name: str) -> int:
    s = raw.strip(b" ")
    if not INT_RE.fullmatch(s):
        raise LayoutError(f"Header field '{name}' is not a plain integer.")
    return int(s)


def _read_exact(f: BinaryIO, offset: int, length: int) -> bytes:
    f.seek(offset)
    b = f.read(length)
    if len(b) != length:
        raise LayoutError(f"Short read at offset {offset} ({len(b)} of {length} bytes).")
    return b


def read_layout(f: BinaryIO) -> Layout:
    """Parse headers from an open binary file. Raises :class:`LayoutError` for unparseable input."""
    f.seek(0, os.SEEK_END)
    size = f.tell()
    if size < 256:
        raise LayoutError(f"File too small ({size} bytes) to contain a 256-byte EDF/BDF header.")
    h = _read_exact(f, 0, 256)
    main = {name: h[off : off + w] for name, off, w in MAIN_FIELDS}
    integrity: list[tuple[str, str]] = []

    version = main["version"]
    if version == EDF_VERSION:
        fmt, bps = "EDF", 2
    elif version == BDF_VERSION:
        fmt, bps = "BDF", 3
    else:
        fmt, bps = "UNKNOWN", 0
        integrity.append(("UNKNOWN_VERSION_FIELD", "Version field is neither '0' + 7 spaces nor 0xFF 'BIOSEMI'."))

    ns = _int_field(main["n_signals"], "n_signals")
    hb = _int_field(main["header_bytes"], "header_bytes")
    nrec = _int_field(main["n_records"], "n_records")
    if ns < 1:
        raise LayoutError(f"Number of signals must be at least 1 (got {ns}).")
    if size < 256 * (ns + 1):
        raise LayoutError(f"File ({size} bytes) is shorter than its {ns} signal headers.")
    raw_sig = _read_exact(f, 256, 256 * ns)
    sig: dict[str, list[bytes]] = {}
    off = 0
    for name, w in SIG_FIELDS:
        sig[name] = [raw_sig[off + w * i : off + w * (i + 1)] for i in range(ns)]
        off += w * ns
    nsamp = [_int_field(x, "n_samples") for x in sig["n_samples"]]
    if any(n < 1 for n in nsamp):
        raise LayoutError("Every signal must have at least 1 sample per data record.")

    reserved = main["reserved"].rstrip(b" ")
    plus = next((m for m in PLUS_MARKERS if reserved.startswith(m)), None)
    rec_size = bps * sum(nsamp)
    spans: list[Span] = []
    o = 0
    for i, n in enumerate(nsamp):
        spans.append(Span(o, bps * n, i))
        o += bps * n
    labels = [x.strip(b" ") for x in sig["label"]]
    ann = [i for i, lab in enumerate(labels) if lab in ANN_LABELS]

    L = Layout(
        file_size=size,
        version=version,
        format=fmt,
        bps=bps,
        is_plus=plus is not None,
        plus_kind=plus[-1:].decode() if plus else "",
        ns=ns,
        hb_declared=hb,
        nrec_declared=nrec,
        main=main,
        sig=sig,
        nsamp=nsamp,
        rec_size=rec_size,
        spans=spans,
        ann_signals=ann,
        integrity=integrity,
    )
    if hb != 256 * (ns + 1):
        integrity.append(
            ("HEADER_GEOMETRY_MISMATCH", f"Header bytes field is {hb}; 256 x (ns + 1) = {256 * (ns + 1)}.")
        )
    if not L.scannable:
        return L

    body = size - hb
    L.nrec_complete, L.trailing_bytes = divmod(body, rec_size)
    if nrec == -1:
        integrity.append(("NREC_UNKNOWN", "n_records is -1 (allowed only while recording); count derived from length."))
        if L.trailing_bytes:
            integrity.append(("RECORD_COUNT_MISMATCH", f"{L.trailing_bytes} trailing bytes after the last complete record."))
    elif nrec < -1 or nrec != L.nrec_complete or L.trailing_bytes:
        integrity.append(
            (
                "RECORD_COUNT_MISMATCH",
                f"Header declares {nrec} record(s); the file holds {L.nrec_complete} complete record(s)"
                f" and {L.trailing_bytes} trailing byte(s).",
            )
        )
    return L


def iter_annotation_spans(f: BinaryIO, L: Layout) -> Iterator[tuple[int, int, int, int, bytes]]:
    """Yield ``(record, k, signal, abs_offset, bytes)`` for every annotation signal span.

    ``k`` is the position of the signal among annotation signals (0 = the timekeeping signal).
    Complete records come first; a trailing partial record yields its annotation spans clipped to the
    bytes present (``record == nrec_complete``).
    """
    if not L.scannable or not L.ann_signals:
        return
    ann_spans = [L.spans[i] for i in L.ann_signals]
    for r in range(L.nrec_complete):
        base = L.record_offset(r)
        for k, sp in enumerate(ann_spans):
            yield r, k, sp.signal, base + sp.offset, _read_exact(f, base + sp.offset, sp.length)
    if L.trailing_bytes:
        r = L.nrec_complete
        base = L.record_offset(r)
        for k, sp in enumerate(ann_spans):
            avail = min(sp.length, L.trailing_bytes - sp.offset)
            if avail > 0:
                yield r, k, sp.signal, base + sp.offset, _read_exact(f, base + sp.offset, avail)


def signal_sha256(f: BinaryIO, L: Layout) -> str | None:
    """SHA-256 over every non-annotation signal span, in record order then signal order.

    Excludes all headers and annotation spans, so equal values before and after a scrub prove that no
    sample byte changed. Reads in windows of at most :data:`WINDOW` bytes.
    """
    if not L.scannable:
        return None
    h = hashlib.sha256()
    keep = [sp for sp in L.spans if sp.signal not in L.ann_signals]
    per = max(1, WINDOW // L.rec_size)
    r = 0
    while r < L.nrec_complete:
        n = min(per, L.nrec_complete - r)
        buf = _read_exact(f, L.record_offset(r), n * L.rec_size)
        mv = memoryview(buf)
        for j in range(n):
            base = j * L.rec_size
            for sp in keep:
                h.update(mv[base + sp.offset : base + sp.offset + sp.length])
        r += n
    return h.hexdigest()
