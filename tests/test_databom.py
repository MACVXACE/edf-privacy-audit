import json
from pathlib import Path
from edf_privacy_audit.databom import generate_databom, write_databom


def _make_synthetic_edf(path: Path, patient: str, recording: str, startdate: str) -> None:
    header = bytearray(b" " * 256)
    header[0:8] = b"0       "
    header[8:88] = patient.encode("latin-1").ljust(80)[:80]
    header[88:168] = recording.encode("latin-1").ljust(80)[:80]
    header[168:176] = startdate.encode("latin-1").ljust(8)[:8]
    header[176:184] = b"00.00.00"
    path.write_bytes(bytes(header))


def test_databom_clean_edf_passes(tmp_path: Path) -> None:
    edf = tmp_path / "sub-01_eeg.edf"
    _make_synthetic_edf(edf, "X X X X", "Startdate X X X X", "01.01.85")

    bom = generate_databom(tmp_path)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.7"
    assert len(bom["components"]) == 1

    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["edf-privacy-audit:overall_status"] == "pass"
    assert props["edf-privacy-audit:zero_retention_mode"] == "true"
    assert "raw_waveform_biometrics_reidentification" in props["edf-privacy-audit:residual_unverified_surfaces"]


def test_databom_zero_retention_canary_never_leaks(tmp_path: Path) -> None:
    canary_name = "CANARY_JANE_DOE_998877"
    canary_dob = "14-MAY-1982"
    edf = tmp_path / "sub-02_eeg.edf"
    _make_synthetic_edf(edf, f"HOSP01 F {canary_dob} {canary_name}", "Startdate 15-APR-2024 DR_SMITH", "15.04.24")

    out_file = tmp_path / "databom.cdx.json"
    bom = write_databom(tmp_path, out_file)
    serialized = out_file.read_text(encoding="utf-8")

    # Must flag the leakage
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["edf-privacy-audit:overall_status"] == "fail"
    comp_props = {p["name"]: p["value"] for p in bom["components"][0]["properties"]}
    assert "edfplus_birthdate_present" in comp_props["edf-privacy-audit:findings"]
    assert "plausible_unmasked_startdate" in comp_props["edf-privacy-audit:findings"]

    # Zero-retention invariant: raw canary strings must NEVER appear in JSON
    assert canary_name not in serialized
    assert canary_dob not in serialized
    assert "DR_SMITH" not in serialized
    assert len(bom["components"][0]["hashes"][0]["content"]) == 64


def test_cli_databom_strict_gate(tmp_path: Path) -> None:
    from edf_privacy_audit.cli import main

    edf = tmp_path / "sub-03_eeg.edf"
    _make_synthetic_edf(edf, "X X X X", "Startdate X X X X", "01.01.85")
    out = tmp_path / "clean.cdx.json"

    assert main(["databom", str(tmp_path), "-o", str(out), "--strict"]) == 0
    assert out.exists()

    dirty = tmp_path / "sub-04_eeg.edf"
    _make_synthetic_edf(dirty, "HOSP99 M 01-JAN-1990 JOHN_TEST", "Startdate X X X X", "12.06.23")
    out_dirty = tmp_path / "dirty.cdx.json"

    assert main(["databom", str(tmp_path), "-o", str(out_dirty), "--strict"]) == 1
    assert "JOHN_TEST" not in out_dirty.read_text(encoding="utf-8")
