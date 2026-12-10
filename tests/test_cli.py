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

    sig_specs = [("EEG Fp1", 10), ("EDF Annotations", 60)]
    labels = "".join(f"{lab:<16}" for lab, _ in sig_specs)
    transducers = "".join(f"{'':<80}" for _ in sig_specs)
    physdim = "".join(f"{'uV':<8}" for _ in sig_specs)
    physmin = "".join(f"{'-100':<8}" for _ in sig_specs)
    physmax = "".join(f"{'100':<8}" for _ in sig_specs)
    digmin = "".join(f"{'-32768':<8}" for _ in sig_specs)
    digmax = "".join(f"{'32767':<8}" for _ in sig_specs)
    prefilt = "".join(f"{'':<80}" for _ in sig_specs)
    nsamp = "".join(f"{n:<8}" for _, n in sig_specs)
    reserved = "".join(f"{'':<32}" for _ in sig_specs)
    sig_hdr = (labels + transducers + physdim + physmin + physmax + digmin + digmax + prefilt + nsamp + reserved).encode("latin-1")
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
