"""Layout geometry and TAL tokenizer unit tests (ruleset epa-2.1)."""

from __future__ import annotations

import io

from edf_privacy_audit.layout import read_layout
from edf_privacy_audit.tal import compare, serialize, tokenize


def test_spans_tile_records_and_c6_offsets(audit_cases) -> None:
    for p in sorted(audit_cases.glob("c*.?df")):
        b = p.read_bytes()
        L = read_layout(io.BytesIO(b))
        assert L.integrity == []
        assert sum(sp.length for sp in L.spans) == L.rec_size
        o = 0
        for sp in L.spans:
            assert sp.offset == o
            o += sp.length
        assert L.hb + L.nrec_complete * L.rec_size == len(b)
    L6 = read_layout(io.BytesIO((audit_cases / "c6_bdfC_all.bdf").read_bytes()))
    # BDF: 3 bytes per sample; 64 + 64 EEG samples, 64 annotation samples
    assert (L6.format, L6.bps, L6.hb, L6.rec_size) == ("BDF", 3, 1024, 576)
    assert [(s.offset, s.length, s.signal) for s in L6.spans] == [(0, 192, 0), (192, 192, 1), (384, 192, 2)]
    assert L6.ann_signals == [2]


def test_tokenize_timekeeping_and_descriptions() -> None:
    span = b"+0\x14\x14Start ZQ1\x14ZQ2\x14\x00+1.5\x152\x14Seizure\x14Witness\x14\x00" + bytes(10)
    p = tokenize(span)
    assert not p.malformed and not p.garbage_after_padding
    assert [t.onset for t in p.tals] == [b"+0", b"+1.5"]
    assert p.tals[0].descs == (b"", b"Start ZQ1", b"ZQ2")
    assert p.tals[1].duration == b"2" and p.tals[1].descs == (b"Seizure", b"Witness")
    for t in p.tals:
        for d, o in zip(t.descs, t.desc_offsets):
            assert span[o : o + len(d)] == d
    assert serialize([(t.onset, t.duration, list(t.descs)) for t in p.tals]) == span.rstrip(b"\x00") + b"\x00"


def test_tokenize_flags_malformed_and_garbage() -> None:
    p = tokenize(b"+0\x14\x14\x00+2\x14no terminator here")
    assert p.malformed and [d for _, d in p.loose] == [b"+2", b"no terminator here"]
    p = tokenize(b"+0\x14\x14\x00" + bytes(8) + b"HIDDEN" + bytes(4))
    assert p.garbage_after_padding and [d for _, d in p.loose] == [b"HIDDEN"]
    p = tokenize(b"x0\x14note\x14\x00")
    assert p.malformed and b"note" in [d for _, d in p.loose]
    p = tokenize(b"+1\x14ab\x00cd\x14\x00")  # NUL inside a TAL
    assert p.malformed


def test_decimal_onset_compare_is_exact() -> None:
    assert compare(b"+10", b"+9") == 1
    assert compare(b"+0.10", b"+0.1") == 0
    assert compare(b"-0", b"+0") == 0
    assert compare(b"-1.5", b"-1.25") == -1
    assert compare(b"+100000000000000000001", b"+100000000000000000000.9") == 1
