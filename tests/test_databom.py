import json
from pathlib import Path
from edf_privacy_audit.databom import generate_databom, write_databom


def _make_header_only(path: Path, patient: str, recording: str, startdate: str) -> None:
    """The v2.0 fixture: a bare 256-byte header with blank numeric fields (not a parseable EDF file)."""
    header = bytearray(b" " * 256)
    header[0:8] = b"0       "
    header[8:88] = patient.encode("latin-1").ljust(80)[:80]
    header[88:168] = recording.encode("latin-1").ljust(80)[:80]
    header[168:176] = startdate.encode("latin-1").ljust(8)[:8]
    header[176:184] = b"00.00.00"
    path.write_bytes(bytes(header))


def _make_synthetic_edf(path: Path, patient: str, recording: str, startdate: str) -> None:
    """Same header text as v2.0, completed into a minimal valid EDF+C file (1 EEG signal, 1 record).

    v2.1 DataBOM inspects geometry and annotations, so a header-only file is now reported as incomplete
    (see test_header_only_file_is_incomplete_not_pass).
    """
    ns = 2
    header = bytearray(b" " * 256)
    header[0:8] = b"0       "
    header[8:88] = patient.encode("latin-1").ljust(80)[:80]
    header[88:168] = recording.encode("latin-1").ljust(80)[:80]
    header[168:176] = startdate.encode("latin-1").ljust(8)[:8]
    header[176:184] = b"00.00.00"
    header[184:192] = str(256 * (ns + 1)).encode().ljust(8)
    header[192:236] = b"EDF+C".ljust(44)
    header[236:244] = b"1".ljust(8)
    header[244:252] = b"1".ljust(8)
    header[252:256] = str(ns).encode().ljust(4)
    sig = b""
    for vals, w in ((("EEG Fpz-Cz", "EDF Annotations"), 16), (("", ""), 80), (("uV", ""), 8), (("-100", "-1"), 8),
                    (("100", "1"), 8), (("-32768", "-32768"), 8), (("32767", "32767"), 8), (("", ""), 80),
                    (("4", "8"), 8), (("", ""), 32)):
        sig += b"".join(v.encode().ljust(w) for v in vals)
    data = b"\x00\x00" * 4 + b"+0\x14\x14\x00".ljust(16, b"\x00")
    path.write_bytes(bytes(header) + sig + data)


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


def test_header_only_file_is_incomplete_not_pass(tmp_path: Path) -> None:
    """v2.1 behaviour change: a file whose geometry cannot be parsed is never reported as pass."""
    from edf_privacy_audit.cli import main

    edf = tmp_path / "sub-05_eeg.edf"
    _make_header_only(edf, "X X X X", "Startdate X X X X", "01.01.85")
    bom = generate_databom(tmp_path)
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["edf-privacy-audit:overall_status"] == "fail"
    assert props["edf-privacy-audit:files_incomplete"] == "1"
    comp = {p["name"]: p["value"] for p in bom["components"][0]["properties"]}
    assert comp["edf-privacy-audit:audit_status"] == "incomplete"
    assert comp["edf-privacy-audit:findings"] == "unparseable_header"
    assert main(["databom", str(tmp_path), "-o", str(tmp_path / "x.json"), "--strict"]) == 1
