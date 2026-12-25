"""The Python engine against the hand-written parity spec, plus mutant-corpus invariants."""

from __future__ import annotations

import io
import json
import time

import pytest
from conftest import SPEC

from edf_privacy_audit.cli import main
from edf_privacy_audit.databom import generate_databom
from edf_privacy_audit.layout import LayoutError, read_layout
from edf_privacy_audit.scanner import scan_file, scan_layout
from edf_privacy_audit.scrub import scrub_file


def _vocab(name: str) -> list[bytes]:
    return [t.encode("utf-8") for t in SPEC["vocabs"][name]]


@pytest.mark.parametrize("case", SPEC["cases"], ids=[c["id"] for c in SPEC["cases"]])
def test_case_matches_spec(case: dict, corpus, tmp_path, capsys) -> None:
    path = corpus / "named" / case["file"]
    vocab = _vocab(case["vocab"])
    if case.get("error"):
        with pytest.raises(LayoutError):
            scan_file(path)
        assert main(["scan", str(path)]) == 2
        err = capsys.readouterr().err
        assert err.startswith("ERROR scanning") and "Traceback" not in err
        return
    if "databom" in case:
        bom = generate_databom(path)
        props = {p["name"]: p["value"] for p in bom["components"][0]["properties"]}
        got = [] if props["edf-privacy-audit:findings"] == "none" else props["edf-privacy-audit:findings"].split(",")
        assert got == case["databom"]
        return
    t0 = time.perf_counter()
    rep = scan_file(path, keep_vocab=vocab)
    elapsed = time.perf_counter() - t0
    assert sorted({f.code for f in rep.findings}) == case["codes"]
    assert rep.audit_status == case["status"]
    if "max_seconds" in case:
        assert elapsed < case["max_seconds"]
    for f in rep.findings:
        assert f.spans and f.span_count >= len(f.spans)
        for off, ln in f.spans:
            assert 0 <= off and off + ln <= path.stat().st_size
    if "timekeeping_onsets" in case:
        with path.open("rb") as fh:
            L = read_layout(fh)
            _, _, _, onsets = scan_layout(fh, L, vocab, collect_onsets=True)
        assert [o.decode() for o in onsets] == case["timekeeping_onsets"]
    dst = tmp_path / ("out" + path.suffix)
    srep = scrub_file(path, dst, keep_vocab=vocab)
    assert srep.status == case["scrub"], srep.reason
    if srep.status == "scrubbed":
        assert all(srep.checks.values()) and dst.stat().st_size == path.stat().st_size
        assert not scan_file(dst, keep_vocab=vocab).findings
    else:
        assert not dst.exists()
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".scrub-")] == []
    if "redact_paths_must_hide" in case:
        text = json.dumps(generate_databom(corpus / "named", redact_paths=True))
        for s in case["redact_paths_must_hide"]:
            assert s not in text
        assert case["file"] in json.dumps(generate_databom(corpus / "named"))


def test_scrub_zero_fills_second_annotation_signal(corpus, tmp_path) -> None:
    src = corpus / "named" / "P13_two_ann_signals.edf"
    dst = tmp_path / "p13.edf"
    assert scrub_file(src, dst).status == "scrubbed"
    b = dst.read_bytes()
    assert b"ZQP13SECRET" not in b
    with dst.open("rb") as fh:
        L = read_layout(fh)
    sp = L.spans[L.ann_signals[1]]
    for r in range(L.nrec_complete):
        a = L.record_offset(r) + sp.offset
        assert b[a : a + sp.length] == bytes(sp.length)


def test_scrub_keeps_timekeeping_onset_of_record_5(corpus, tmp_path) -> None:
    dst = tmp_path / "p14.edf"
    assert scrub_file(corpus / "named" / "P14_text_in_timekeeping_rec5.edf", dst).status == "scrubbed"
    b = dst.read_bytes()
    assert b"ZQP14ROOM12B" not in b and b"+5\x14\x14\x00" in b


def test_mutant_invariants(corpus, tmp_path) -> None:
    manifest = json.loads((corpus / "manifest.json").read_text())
    vocab = _vocab("demo")
    assert len(manifest["mutants"]) == 200
    counts = {"error": 0, "incomplete": 0, "full": 0, "scrubbed": 0, "refused": 0}
    for name in manifest["mutants"]:
        p = corpus / "mutants" / name
        try:
            rep = scan_file(p, keep_vocab=vocab)
        except LayoutError:
            counts["error"] += 1
            continue
        if rep.incomplete:
            counts["incomplete"] += 1
        else:
            counts["full"] += 1
            with p.open("rb") as fh:
                L = read_layout(fh)
            assert L.hb + L.nrec_complete * L.rec_size == p.stat().st_size, name  # full coverage
        dst = tmp_path / ("o_" + name)
        srep = scrub_file(p, dst, keep_vocab=vocab)
        counts[srep.status] += 1
        if srep.status == "scrubbed":
            assert all(srep.checks.values()), name
            assert not rep.incomplete, name
        else:
            assert not dst.exists(), name
    assert counts["error"] + counts["incomplete"] + counts["full"] == 200
    print("mutant outcomes:", counts)


def test_corpus_bytes_are_pinned(corpus) -> None:
    """--check-manifest already ran in the fixture; this asserts that it compared every file."""
    m = json.loads((corpus / "manifest.json").read_text())
    assert len(m["named"]) == 46 and m["seed"] == 20261225


def test_cli_scan_reads_file_without_loading_samples(corpus, monkeypatch) -> None:
    """scan never reads more than the headers plus the annotation spans."""
    reads = []
    real_open = io.open

    class Spy(io.BufferedReader):
        def read(self, n=-1):  # noqa: D401
            b = super().read(n)
            reads.append(len(b))
            return b

    path = corpus / "named" / "F12a_1MiB_description.edf"
    with real_open(path, "rb", buffering=0) as raw:
        fh = Spy(raw)
        L = read_layout(fh)
        scan_layout(fh, L)
    assert sum(reads) <= 256 * (L.ns + 1) + L.nrec_complete * sum(L.spans[i].length for i in L.ann_signals)
