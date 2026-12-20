"""Unit tests for the standalone edf-privacy-audit scanner and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from edf_privacy_audit.cli import main
from edf_privacy_audit.scanner import scan_file


def _make_edf_plus(
    path: Path,
    *,
    patient: str,
    recording: str,
    startdate: str,
    tal_payload: bytes,
    eeg_label: str = "EEG Fp1",
    transducers: tuple[str, str] = ("", ""),
    prefilters: tuple[str, str] = ("", ""),
    sig_reserved: tuple[str, str] = ("", ""),
) -> Path:
    ns = 2
    hb = 256 * (ns + 1)
    main_hdr = (
        f"{'0':<8}"
        f"{patient:<80}"
        f"{recording:<80}"
        f"{startdate:<8}"
        f"{'00.00.00':<8}"
        f"{hb:<8}"
        f"{'EDF+C':<44}"
        f"{'1':<8}"
        f"{'1':<8}"
        f"{ns:<4}"
    ).encode("latin-1")
    assert len(main_hdr) == 256

    sig_specs = [(eeg_label, 10), ("EDF Annotations", 60)]
    labels = "".join(f"{lab:<16}" for lab, _ in sig_specs)
    transducer = "".join(f"{t:<80}" for t in transducers)
    physdim = "".join(f"{'uV':<8}" for _ in sig_specs)
    physmin = "".join(f"{'-100':<8}" for _ in sig_specs)
    physmax = "".join(f"{'100':<8}" for _ in sig_specs)
    digmin = "".join(f"{'-32768':<8}" for _ in sig_specs)
    digmax = "".join(f"{'32767':<8}" for _ in sig_specs)
    prefilt = "".join(f"{t:<80}" for t in prefilters)
    nsamp = "".join(f"{n:<8}" for _, n in sig_specs)
    reserved = "".join(f"{t:<32}" for t in sig_reserved)
    sig_hdr = (labels + transducer + physdim + physmin + physmax + digmin + digmax + prefilt + nsamp + reserved).encode("latin-1")
    assert len(sig_hdr) == 256 * ns

    eeg_bytes = b"\x00\x00" * 10
    tal_padded = tal_payload.ljust(120, b"\x00")[:120]
    path.write_bytes(main_hdr + sig_hdr + eeg_bytes + tal_padded)
    return path


def test_detects_header_and_tal_leaks(tmp_path: Path, capsys) -> None:
    leaky = _make_edf_plus(
        tmp_path / "leaky.edf",
        patient="P123 M 14-MAY-1989 Doe_John",
        recording="Startdate 12-NOV-2024 HOSP-99 TECH-A EQ-1",
        startdate="12.11.24",
        tal_payload=b"+0\x14\x14\x00+1.5\x14Patient John Doe room 4B\x14\x00",
    )
    report = scan_file(leaky)
    codes = {f.code for f in report.findings}
    assert codes == {
        "PATIENT_ID_NOT_SCRUBBED",
        "RECORDING_ID_NOT_SCRUBBED",
        "REAL_STARTDATE",
        "NON_EMPTY_TAL_ANNOTATIONS",
    }

    assert main(["scan", str(leaky), "--strict", "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["files_scanned"] == 1
    assert out["files_with_findings"] == 1
    assert main(["scan", str(leaky)]) == 0


def test_clean_anonymized_edf_passes_strict(tmp_path: Path, capsys) -> None:
    clean = _make_edf_plus(
        tmp_path / "clean.edf",
        patient="X X X X",
        recording="Startdate X X X X",
        startdate="01.01.85",
        tal_payload=b"+0\x14\x14\x00",
    )
    report = scan_file(clean)
    assert not report.has_findings
    assert main(["scan", str(clean), "--strict"]) == 0
    assert "[CLEAN]" in capsys.readouterr().out


LEAKY_RAW_STRINGS = ("Doe_John", "14-MAY-1989", "12-NOV-2024", "HOSP-99", "12.11.24", "2024-11-12", "John Doe room 4B")


def _make_leaky(tmp_path: Path) -> Path:
    return _make_edf_plus(
        tmp_path / "leaky.edf",
        patient="P123 M 14-MAY-1989 Doe_John",
        recording="Startdate 12-NOV-2024 HOSP-99 TECH-A EQ-1",
        startdate="12.11.24",
        tal_payload=b"+0\x14\x14\x00+1.5\x14Patient John Doe room 4B\x14\x00",
    )


def test_scan_default_output_echoes_samples(tmp_path: Path, capsys) -> None:
    leaky = _make_leaky(tmp_path)
    assert main(["scan", str(leaky)]) == 0
    human = capsys.readouterr().out
    assert "Doe_John" in human and "John Doe room 4B" in human and "12.11.24" in human

    assert main(["scan", str(leaky), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    samples = {f["code"]: f["sample"] for f in out["reports"][0]["findings"]}
    assert "Doe_John" in samples["PATIENT_ID_NOT_SCRUBBED"]
    assert samples["REAL_STARTDATE"] == "12.11.24"


def test_scan_redact_hides_raw_text_and_keeps_exit_codes(tmp_path: Path, capsys) -> None:
    leaky = _make_leaky(tmp_path)

    assert main(["scan", str(leaky), "--redact"]) == 0
    human = capsys.readouterr().out
    assert "4 FINDING(S)" in human
    assert human.count("sample='<redacted>'") == 4
    for raw in LEAKY_RAW_STRINGS:
        assert raw not in human, raw

    assert main(["scan", str(leaky), "--redact", "--json", "--strict"]) == 1
    text = capsys.readouterr().out
    for raw in LEAKY_RAW_STRINGS:
        assert raw not in text, raw
    findings = json.loads(text)["reports"][0]["findings"]
    assert len(findings) == 4
    assert all(f["sample"] == "<redacted>" for f in findings)


def test_signal_header_reserved_and_dates_flagged(tmp_path: Path) -> None:
    edf = _make_edf_plus(
        tmp_path / "sig.edf",
        patient="X X X X",
        recording="Startdate X X X X",
        startdate="01.01.85",
        tal_payload=b"+0\x14\x14\x00",
        eeg_label="EEG 03.04.21",
        transducers=("AgAgCl 14-MAY-1989", ""),
        prefilters=("HP:0.1Hz 2024-11-12", ""),
        sig_reserved=("", "ZQSECRETNOTE"),
    )
    by_code = {f.code: f for f in scan_file(edf).findings}
    assert set(by_code) == {"SIGNAL_HEADER_DATE", "NONSTANDARD_SIGNAL_RESERVED"}

    dated = by_code["SIGNAL_HEADER_DATE"]
    assert dated.severity == "high"
    assert "label[0]" in dated.message and "transducer[0]" in dated.message and "prefiltering[0]" in dated.message
    assert "14-MAY-1989" in dated.sample and "2024-11-12" in dated.sample and "03.04.21" in dated.sample
    assert "14-MAY-1989" not in dated.message

    reserved = by_code["NONSTANDARD_SIGNAL_RESERVED"]
    assert reserved.severity == "medium"
    assert "index 1" in reserved.message
    assert reserved.sample == "ZQSECRETNOTE"
    assert main(["scan", str(edf), "--strict"]) == 1


def test_typical_signal_header_text_stays_clean(tmp_path: Path, capsys) -> None:
    edf = _make_edf_plus(
        tmp_path / "typical.edf",
        patient="X X X X",
        recording="Startdate X X X X",
        startdate="01.01.85",
        tal_payload=b"+0\x14\x14\x00",
        eeg_label="EEG Fpz-Cz",
        transducers=("AgAgCl electrode", ""),
        prefilters=("HP:0.1Hz LP:75Hz N:50Hz", ""),
    )
    assert not scan_file(edf).has_findings
    assert main(["scan", str(edf), "--strict"]) == 0
    assert "[CLEAN]" in capsys.readouterr().out
