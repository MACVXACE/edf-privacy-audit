"""Spec-preserving local scrubber for EDF/EDF+/BDF/BDF+ files, with a six-check verifier.

What it changes (ruleset ``epa-2.1``):

* main header: patient -> ``X X X X``; recording -> ``Startdate X X X X``; startdate -> ``01.01.85`` (the EDF+
  clipping date); starttime -> ``00.00.00`` unless ``keep_time`` (defence in depth: ``scan`` does not flag
  starttime on its own); reserved -> only the ``EDF+C``/``EDF+D``/``BDF+C``/``BDF+D``/``24BIT`` marker.
* signal headers: ``transducer``, ``prefiltering`` and per-signal ``reserved`` -> blank, for every signal.
* annotations: every description is removed unless it is in ``keep_vocab`` (exact bytes; empty by default).
  The timekeeping TAL of each record keeps its onset bytes and its empty first annotation, so EDF+D record
  times and gaps cannot move. A TAL left with no description is dropped; the span is zero-padded to its
  original length.

What it never changes: the version field (``0xFF BIOSEMI`` stays), header size, record count, record duration,
signal labels, physical/digital ranges, sample counts, any signal sample byte, or the file length.

The output is written to a temporary file next to the destination and renamed only after all six checks pass:

1. output size == input size
2. output geometry == input geometry
3. ``signal_sha256`` in == out
4. timekeeping onset bytes in == out (every record)
5. kept ``(onset, duration, description)`` multiset == input's allowlisted multiset
6. re-scan of the output (same keep-vocabulary) reports no finding
"""

from __future__ import annotations

import collections
import hashlib
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from . import rules
from .layout import MAIN, WINDOW, Layout, read_layout
from .scanner import scan_layout
from .tal import is_blank, serialize, tokenize

#: Integrity problems that make a file unsafe to rewrite (the scrubber refuses, writes nothing).
REFUSE_CODES = frozenset(rules.INTEGRITY_CODES)
BLANKED_SIGNAL_FIELDS = ("transducer", "prefiltering", "reserved")
CHECKS = ("size", "geometry", "signal_sha256", "timekeeping_onsets", "kept_annotations", "rescan_clean")


@dataclass
class ScrubReport:
    """Outcome of :func:`scrub_file`. ``status`` is ``"scrubbed"`` (all six checks passed, output written) or
    ``"refused"`` (nothing written; ``reason`` says why)."""

    src: str
    dst: str
    status: str
    reason: str = ""
    refused_codes: list[str] = field(default_factory=list)
    checks: dict[str, bool] = field(default_factory=dict)
    signal_sha256_in: str | None = None
    signal_sha256_out: str | None = None
    output_sha256: str | None = None
    timekeeping_onsets: int = 0
    kept: dict[str, int] = field(default_factory=dict)
    removed_descriptions: int = 0
    header_fields_rewritten: list[str] = field(default_factory=list)
    signal_fields_blanked: list[str] = field(default_factory=list)
    keep_time: bool = False
    ruleset: str = rules.RULESET

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def _new_header(L: Layout, keep_time: bool) -> tuple[bytes, list[str], list[str]]:
    hdr = bytearray()
    m = dict(L.main)
    res = m["reserved"].rstrip(b" ")
    if res not in rules.SAFE_RESERVED:
        res = next((mk for mk in (b"EDF+C", b"EDF+D", b"BDF+C", b"BDF+D") if res.startswith(mk)), b"")
    new = {
        "patient": b"X X X X",
        "recording": b"Startdate X X X X",
        "startdate": b"01.01.85",
        "reserved": res,
    }
    if not keep_time:
        new["starttime"] = b"00.00.00"
    changed = []
    for name, val in new.items():
        w = MAIN[name][1]
        val = val.ljust(w, b" ")
        if m[name] != val:
            changed.append(name)
        m[name] = val
    for name, off, w in (("version", 0, 8), ("patient", 8, 80), ("recording", 88, 80), ("startdate", 168, 8),
                         ("starttime", 176, 8), ("header_bytes", 184, 8), ("reserved", 192, 44),
                         ("n_records", 236, 8), ("duration", 244, 8), ("n_signals", 252, 4)):
        assert len(hdr) == off
        hdr += m[name]
    blanked = []
    from .layout import SIG_FIELDS

    for name, w in SIG_FIELDS:
        for i in range(L.ns):
            v = L.sig[name][i]
            if name in BLANKED_SIGNAL_FIELDS:
                if v != b" " * w:
                    blanked.append(f"{name}[{i}]")
                v = b" " * w
            hdr += v
    return bytes(hdr), changed, blanked


def _rewrite_span(span: bytes, k: int, vocab: frozenset[bytes], kept: collections.Counter, stats: dict) -> bytes:
    p = tokenize(span)
    out = []
    for j, t in enumerate(p.tals):
        if k == 0 and j == 0 and t.start == 0 and t.descs and t.descs[0] == b"":
            keep = [d for d in t.descs[1:] if d in vocab]
            stats["removed"] += sum(1 for d in t.descs[1:] if d not in vocab and not is_blank(d))
            out.append((t.onset, t.duration, [b""] + keep))
        else:
            keep = [d for d in t.descs if d in vocab]
            stats["removed"] += sum(1 for d in t.descs if d not in vocab and not is_blank(d))
            if keep:
                out.append((t.onset, t.duration, keep))
        for d in keep:
            kept[d] += 1
    stats["removed"] += len(p.loose)
    new = serialize(out)
    if len(new) > len(span):  # cannot happen: output is a byte subset of the input TALs
        raise AssertionError("scrubbed TAL longer than its span")
    return new + b"\x00" * (len(span) - len(new))


def _allowlisted_multiset(f, L: Layout, vocab: frozenset[bytes]) -> collections.Counter:
    from .layout import iter_annotation_spans

    c: collections.Counter = collections.Counter()
    for _r, _k, _s, _off, data in iter_annotation_spans(f, L):
        for t in tokenize(data).tals:
            for d in t.descs:
                if d in vocab:
                    c[(t.onset, t.duration, d)] += 1
    return c


def _hashes(f, L: Layout) -> tuple[str, str | None]:
    from .databom import _hash_edf

    return _hash_edf(f, L)


def scrub_file(
    src: str | Path,
    dst: str | Path,
    *,
    keep_vocab: Iterable[bytes] = (),
    keep_time: bool = False,
    overwrite: bool = False,
) -> ScrubReport:
    """Write a scrubbed copy of ``src`` to ``dst`` and verify it. See the module docstring for the rules.

    Returns a :class:`ScrubReport`. On ``status == "refused"`` nothing is written to ``dst``.

    Raises:
        FileExistsError: ``dst`` exists and ``overwrite`` is False.
        ValueError: ``src`` and ``dst`` are the same file, or (:class:`~edf_privacy_audit.layout.LayoutError`)
            ``src`` cannot be parsed as EDF/BDF at all.
        OSError: a file cannot be read or written.
    """
    src_p, dst_p = Path(src), Path(dst)
    vocab = frozenset(keep_vocab)
    rep = ScrubReport(src=str(src_p), dst=str(dst_p), status="refused", keep_time=keep_time)
    if dst_p.exists():
        if src_p.resolve() == dst_p.resolve():
            raise ValueError("Source and destination are the same file; scrub never edits in place.")
        if not overwrite:
            raise FileExistsError(f"Destination exists: {dst_p} (use --overwrite).")

    with src_p.open("rb") as f:
        L = read_layout(f)
        found_in, _cov, _allow, onsets_in = scan_layout(f, L, vocab, collect_onsets=True)
        bad = sorted({fd.code for fd in found_in if fd.code in REFUSE_CODES})
        if bad:
            rep.refused_codes = bad
            rep.reason = ("Integrity problem(s) " + ", ".join(bad) + ": the file's layout cannot be trusted, so it "
                          "was not rewritten. Repair or re-export it, then scan again.")
            return rep
        kept_in = _allowlisted_multiset(f, L, vocab)
        _fsha_in, sig_in = _hashes(f, L)

        hdr, changed, blanked = _new_header(L, keep_time)
        rep.header_fields_rewritten, rep.signal_fields_blanked = changed, blanked
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".scrub-", suffix=dst_p.suffix, dir=str(dst_p.parent))
        tmp = Path(tmp_name)
        kept: collections.Counter = collections.Counter()
        stats = {"removed": 0}
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(hdr)
                ann = [(k, L.spans[i]) for k, i in enumerate(L.ann_signals)]
                per = max(1, WINDOW // L.rec_size)
                r = 0
                f.seek(L.hb)
                while r < L.nrec_complete:
                    n = min(per, L.nrec_complete - r)
                    buf = bytearray(f.read(n * L.rec_size))
                    for j in range(n):
                        base = j * L.rec_size
                        for k, sp in ann:
                            a, b = base + sp.offset, base + sp.offset + sp.length
                            buf[a:b] = _rewrite_span(bytes(buf[a:b]), k, vocab, kept, stats)
                    out.write(buf)
                    r += n
                out.flush()
                os.fsync(out.fileno())
            rep.removed_descriptions = stats["removed"]
            rep.kept = {d.decode("utf-8"): n for d, n in sorted(kept.items())}

            # ------------------------------------------------------------------ verify
            with tmp.open("rb") as g:
                L2 = read_layout(g)
                found_out, _c2, _a2, onsets_out = scan_layout(g, L2, vocab, collect_onsets=True)
                kept_out = _allowlisted_multiset(g, L2, vocab)
                fsha_out, sig_out = _hashes(g, L2)
            rep.signal_sha256_in, rep.signal_sha256_out, rep.output_sha256 = sig_in, sig_out, fsha_out
            rep.timekeeping_onsets = len(onsets_out)
            rep.checks = {
                "size": L2.file_size == L.file_size,
                "geometry": L2.geometry() == L.geometry(),
                "signal_sha256": sig_in is not None and sig_in == sig_out,
                "timekeeping_onsets": onsets_in == onsets_out,
                "kept_annotations": kept_in == kept_out,
                "rescan_clean": not found_out,
            }
            if not all(rep.checks.values()):
                failed = [c for c in CHECKS if not rep.checks[c]]
                rep.refused_codes = sorted({fd_.code for fd_ in found_out})
                rep.reason = ("Verifier check(s) failed: " + ", ".join(failed)
                              + (" (re-scan still reports " + ", ".join(rep.refused_codes) + ")"
                                 if rep.refused_codes else "") + ". No output was written.")
                tmp.unlink()
                return rep
            os.replace(tmp, dst_p)
        except BaseException:
            if tmp.exists():
                tmp.unlink()
            raise
    rep.status = "scrubbed"
    return rep


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(WINDOW), b""):
            h.update(chunk)
    return h.hexdigest()
