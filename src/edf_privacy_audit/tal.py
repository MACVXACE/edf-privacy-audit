"""Byte-level EDF+/BDF+ TAL (Time-stamped Annotations List) tokenizer and serializer.

Grammar (EDF+ spec), tokenized on bytes, never on decoded text::

    span   := TAL* PAD
    TAL    := ONSET [0x15 DURATION] 0x14 (DESC 0x14)* 0x00
    ONSET  := ('+' | '-') DIGITS ['.' DIGITS]
    PAD    := 0x00*

A TAL ends at the first ``0x14 0x00``. The first annotation of the first TAL of the first annotation signal
in each data record is empty: its onset is the record start time ("timekeeping TAL").
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

ONSET_RE = re.compile(rb"[+-][0-9]+(?:\.[0-9]+)?")
DURATION_RE = re.compile(rb"[0-9]+(?:\.[0-9]+)?")
BLANK = b" \t\n\r\x0b\x0c"


@dataclass(frozen=True)
class Tal:
    onset: bytes
    duration: bytes | None
    descs: tuple[bytes, ...]
    start: int  # offset of the TAL within the span
    desc_offsets: tuple[int, ...]  # offset of each description within the span


@dataclass
class TalParse:
    tals: list[Tal] = field(default_factory=list)
    malformed: bool = False
    garbage_after_padding: bool = False
    # Free text found in a malformed region (offset within span, bytes). Treated as annotation text.
    loose: list[tuple[int, bytes]] = field(default_factory=list)


def is_blank(desc: bytes) -> bool:
    return not desc.strip(BLANK)


def _split_descs(body: bytes, base: int) -> tuple[list[bytes], list[int]]:
    parts, offs, p = [], [], 0
    while True:
        q = body.find(b"\x14", p)
        if q < 0:
            parts.append(body[p:])
            offs.append(base + p)
            return parts, offs
        parts.append(body[p:q])
        offs.append(base + p)
        p = q + 1


def tokenize(span: bytes) -> TalParse:
    """Tokenize one annotation-signal span. Never raises; problems are flags on the result."""
    res = TalParse()
    n = len(span)
    p = 0
    while p < n and span[p] != 0:
        e = span.find(b"\x14\x00", p)
        if e < 0:
            res.malformed = True
            body = span[p:].rstrip(b"\x00")
            for d, o in zip(*_split_descs(body, p)):
                if not is_blank(d):
                    res.loose.append((o, d))
            return res
        tal = span[p : e + 1]  # up to and including the final 0x14
        t = tal.find(b"\x14")
        stamp = tal[:t]
        onset, sep, dur = stamp.partition(b"\x15")
        descs, offs = _split_descs(tal[t + 1 : -1], p + t + 1) if len(tal) > t + 1 else ([], [])
        ok = bool(ONSET_RE.fullmatch(onset)) and (not sep or bool(DURATION_RE.fullmatch(dur))) and b"\x00" not in tal
        if not ok:
            res.malformed = True
            for d, o in zip(descs, offs):
                if not is_blank(d):
                    res.loose.append((o, d))
            if not ONSET_RE.fullmatch(onset) and not is_blank(stamp):
                res.loose.append((p, stamp))
        else:
            res.tals.append(Tal(onset, dur if sep else None, tuple(descs), p, tuple(offs)))
        p = e + 2
    if any(span[p:]):
        res.garbage_after_padding = True
        q = p
        while q < n:
            if span[q] == 0:
                q += 1
                continue
            z = span.find(b"\x00", q)
            z = n if z < 0 else z
            chunk = span[q:z]
            for d, o in zip(*_split_descs(chunk, q)):
                if not is_blank(d):
                    res.loose.append((o, d))
            q = z
    return res


def serialize(tals: list[tuple[bytes, bytes | None, list[bytes]]]) -> bytes:
    """Serialize ``(onset, duration, descs)`` triples back to TAL bytes, copying every byte verbatim."""
    out = bytearray()
    for onset, dur, descs in tals:
        out += onset
        if dur is not None:
            out += b"\x15" + dur
        out += b"\x14"
        for d in descs:
            out += d + b"\x14"
        out += b"\x00"
    return bytes(out)


def _dec_key(onset: bytes) -> tuple[int, str, str]:
    """Exact ordering key for a decimal onset like b'+12.50' (no float rounding)."""
    neg = onset[:1] == b"-"
    body = onset[1:].decode("ascii")
    ip, _, fp = body.partition(".")
    return (-1 if neg else 1, ip.lstrip("0") or "0", fp.rstrip("0"))


def onset_lt_or_eq(a: bytes, b: bytes) -> bool:
    """True if decimal onset ``b`` <= ``a`` (i.e. the sequence a, b does not increase)."""
    return compare(b, a) <= 0


def compare(a: bytes, b: bytes) -> int:
    sa, ia, fa = _dec_key(a)
    sb, ib, fb = _dec_key(b)
    if ia == "0" and not fa:
        sa = 1
    if ib == "0" and not fb:
        sb = 1
    if sa != sb:
        return -1 if sa < sb else 1
    # same sign: compare magnitudes
    if len(ia) != len(ib):
        mag = -1 if len(ia) < len(ib) else 1
    elif ia != ib:
        mag = -1 if ia < ib else 1
    else:
        w = max(len(fa), len(fb))
        xa, xb = fa.ljust(w, "0"), fb.ljust(w, "0")
        mag = 0 if xa == xb else (-1 if xa < xb else 1)
    return mag * sa
