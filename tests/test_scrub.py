"""Scrubber contract: what changes, what never changes, and refusals."""

from __future__ import annotations

import json

import pytest

from edf_privacy_audit.cli import main
from edf_privacy_audit.layout import read_layout
from edf_privacy_audit.scrub import scrub_file

DEMO = [b"Sleep stage W", b"Seizure", b"Photic 10Hz"]


def test_header_and_signal_fields_rewritten(audit_cases, tmp_path) -> None:
    src, dst = audit_cases / "c6_bdfC_all.bdf", tmp_path / "c6.bdf"
    rep = scrub_file(src, dst, keep_vocab=DEMO)
    assert rep.status == "scrubbed"
    a, b = src.read_bytes(), dst.read_bytes()
    assert b[:8] == b"\xffBIOSEMI" == a[:8]
    assert b[8:88].rstrip() == b"X X X X" and b[88:168].rstrip() == b"Startdate X X X X"
    assert b[168:176] == b"01.01.85" and b[176:184] == b"00.00.00"
    assert b[192:236].rstrip() == b"BDF+C"
    assert b[184:192] == a[184:192] and b[236:256] == a[236:256]
    with dst.open("rb") as fh:
        L = read_layout(fh)
    for name in ("transducer", "prefiltering", "reserved"):
        assert all(v.strip() == b"" for v in L.sig[name]), name
    with src.open("rb") as fh:
        La = read_layout(fh)
    for name in ("label", "physdim", "physmin", "physmax", "digmin", "digmax", "n_samples"):
        assert L.sig[name] == La.sig[name], name
    assert set(rep.header_fields_rewritten) == {"patient", "recording", "startdate", "starttime"}
    assert "prefiltering[1]" in rep.signal_fields_blanked and "transducer[0]" in rep.signal_fields_blanked


def test_keep_time(audit_cases, tmp_path) -> None:
    rep = scrub_file(audit_cases / "c1_edfC_header.edf", tmp_path / "o.edf", keep_time=True)
    assert rep.status == "scrubbed" and (tmp_path / "o.edf").read_bytes()[176:184] == b"14.30.00"


def test_c4_gap_and_post_gap_tag_preserved(audit_cases, tmp_path) -> None:
    dst = tmp_path / "c4.edf"
    rep = scrub_file(audit_cases / "c4_edfD_tal_gap.edf", dst, keep_vocab=DEMO)
    assert rep.status == "scrubbed" and rep.timekeeping_onsets == 10
    b = dst.read_bytes()
    assert b[192:197] == b"EDF+D"
    for o in (b"+4\x14\x14\x00", b"+10\x14\x14\x00", b"+11\x14\x14\x00+11\x153\x14Photic 10Hz\x14\x00"):
        assert o in b
    assert rep.kept == {"Photic 10Hz": 1, "Seizure": 1, "Sleep stage W": 1}


def test_scrub_is_idempotent(audit_cases, tmp_path) -> None:
    a = tmp_path / "a.edf"
    scrub_file(audit_cases / "c3_edfC_tal.edf", a, keep_vocab=DEMO)
    b = tmp_path / "b.edf"
    rep = scrub_file(a, b, keep_vocab=DEMO)
    assert rep.status == "scrubbed" and a.read_bytes() == b.read_bytes()


def test_refuses_to_overwrite_or_edit_in_place(audit_cases, tmp_path, capsys) -> None:
    src = audit_cases / "c1_edfC_header.edf"
    with pytest.raises(ValueError):
        scrub_file(src, src, overwrite=True)
    out = tmp_path / "x.edf"
    out.write_bytes(b"keep me")
    with pytest.raises(FileExistsError):
        scrub_file(src, out)
    assert out.read_bytes() == b"keep me"
    assert main(["scrub", str(src), "-o", str(out)]) == 2
    assert "exists" in capsys.readouterr().err


def test_cli_scrub_json_and_databom(audit_cases, tmp_path, capsys) -> None:
    vocab = tmp_path / "vocab.txt"
    vocab.write_bytes(b"Sleep stage W\r\nSeizure\nPhotic 10Hz\n")
    out, bom = tmp_path / "o.bdf", tmp_path / "o.cdx.json"
    rc = main(["scrub", str(audit_cases / "c6_bdfC_all.bdf"), "-o", str(out), "--keep-vocab", str(vocab),
               "--databom", str(bom)])
    assert rc == 0
    text = capsys.readouterr().out
    assert "verified 6/6" in text and "0 findings outside the allowlist (3 vocab entries)" in text
    props = {p["name"]: p["value"] for p in json.loads(bom.read_text())["metadata"]["properties"]}
    assert props["edf-privacy-audit:overall_status"] == "pass"
    assert props["edf-privacy-audit:paths_redacted"] == "true"
    assert main(["scan", str(out), "--keep-vocab", str(vocab), "--strict"]) == 0
    assert main(["scan", str(out), "--strict"]) == 1  # tags still present without the vocab
