"""The published OpenNeuro census is frozen as ruleset census-v1 (the v2.0 DataBOM rules).

scripts/openneuro_census.py keeps its own classifier. These tests pin its behaviour on 40 header byte strings and
check that the published aggregate JSON is internally consistent, so a change to the shared epa-2.1 rules can
never silently change a published number. Includes the known census-v1 defect found on 2026-12-25: its
*_scans.tsv check uses \\b...\\b and therefore never matches the BIDS acq_time form 2024-03-15T09:30:00.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def census():
    if "httpx" not in sys.modules:  # the classifier does not use httpx; stub it so no network client is needed
        stub = types.ModuleType("httpx")
        stub.__getattr__ = lambda name: type(name, (Exception,), {})  # type annotations only
        sys.modules["httpx"] = stub
    spec = importlib.util.spec_from_file_location("openneuro_census", ROOT / "scripts/openneuro_census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def hdr(patient: str, recording: str, startdate: str) -> bytes:
    return (b"0       " + patient.encode("latin-1").ljust(80)[:80] + recording.encode("latin-1").ljust(80)[:80]
            + startdate.encode("latin-1").ljust(8)[:8] + b"00.00.00").ljust(256, b" ")


C, B, N = "compliant_placeholder", "edfplus_birthdate_present", "non_placeholder_patient_string"
RS, RP = "edfplus_recording_startdate_present", "non_placeholder_provenance"
PL, PD, MD = "plausible_unmasked_date", "placeholder_date", "malformed_date"

TABLE = [
    # (patient, recording, startdate) -> (patient class, recording class, startdate class); v2.0 rules
    (("X X X X", "Startdate X X X X", "01.01.85"), (C, C, PD)),
    (("", "", ""), (C, C, PD)),
    (("x x x x", "startdate x x x x", "01.01.00"), (C, C, PD)),
    (("ANON", "STARTDATE NONE", "00.00.00"), (C, C, PD)),
    (("ANONYMOUS 0 X X", "Startdate 0 X X X", "01.01.01"), (C, C, PD)),
    (("NONE", "X", "85.01.01"), (C, C, PD)),
    (("X F X X", "Startdate X X X X", "01.01.85"), (N, C, PD)),
    (("xx xx", "Startdate X X X X", "01.01.85"), (N, C, PD)),
    (("anonymized", "Startdate X", "01.01.85"), (N, C, PD)),
    (("N/A", "Startdate X", "01.01.85"), (N, C, PD)),
    (("P1 F 02-MAY-1951 Doe_Jane", "Startdate X X X X", "01.01.85"), (B, C, PD)),
    (("P1 M 31-DEC-2001 X", "Startdate X X X X", "01.01.85"), (B, C, PD)),
    (("P1 M 32-DEC-2001 X", "Startdate X X X X", "01.01.85"), (N, C, PD)),
    (("P1 02-MAY-1951", "Startdate X X X X", "01.01.85"), (N, C, PD)),
    (("02-MAY-1951 a b", "Startdate X X X X", "01.01.85"), (B, C, PD)),
    (("a b c d 02-MAY-1951", "Startdate X X X X", "01.01.85"), (N, C, PD)),
    (("P1 F 02-may-1951 X", "Startdate X X X X", "01.01.85"), (B, C, PD)),
    (("P1 F 02-MAY-1851 X", "Startdate X X X X", "01.01.85"), (N, C, PD)),
    (("X X X X", "Startdate 02-MAR-2002 X X X", "01.01.85"), (C, RS, PD)),
    (("X X X X", "Startdate 01-JAN-1985 X X X", "01.01.85"), (C, RS, PD)),
    (("X X X X", "Startdate X HOSP-99 X X", "01.01.85"), (C, RP, PD)),
    (("X X X X", "Telemetry03", "01.01.85"), (C, RP, PD)),
    (("X X X X", "a b 02-MAR-2002", "01.01.85"), (C, RS, PD)),
    (("X X X X", "a b c 02-MAR-2002", "01.01.85"), (C, RP, PD)),
    (("X X X X", "Startdate X X X X", "02.03.02"), (C, C, PL)),
    (("X X X X", "Startdate X X X X", "31.12.99"), (C, C, PL)),
    (("X X X X", "Startdate X X X X", "31.02.99"), (C, C, PL)),  # census-v1 checks shape, not calendar
    (("X X X X", "Startdate X X X X", "00.01.99"), (C, C, MD)),
    (("X X X X", "Startdate X X X X", "01.13.99"), (C, C, MD)),
    (("X X X X", "Startdate X X X X", "xx.xx.xx"), (C, C, MD)),
    (("X X X X", "Startdate X X X X", "14.03.yy"), (C, C, MD)),
    (("X X X X", "Startdate X X X X", "1.1.85"), (C, C, MD)),
    (("X X X X", "Startdate X X X X", "01-01-85"), (C, C, MD)),
    (("X X X X", "Startdate X X X X", "01/01/85"), (C, C, MD)),
    (("Doe John", "Startdate X X X X", "01.01.85"), (N, C, PD)),
    (("0 0 0", "0 0", "01.01.85"), (C, C, PD)),
    (("XXX", "Startdate X X X X", "01.01.85"), (N, C, PD)),
    (("Ren\xe9 X X X", "Startdate X X X X", "01.01.85"), (N, C, PD)),
    (("X X X X", "Startdate X X X X", "12.11.24"), (C, C, PL)),
    (("P123 M 14-MAY-1989 Doe_John", "Startdate 12-NOV-2024 HOSP-99 TECH-A EQ-1", "12.11.24"), (B, RS, PL)),
]


def test_table_has_40_rows() -> None:
    assert len(TABLE) == 40


@pytest.mark.parametrize("fields,expected", TABLE)
def test_census_v1_classes_frozen(census, fields, expected) -> None:
    got = census.classify_edf_header_in_ram(hdr(*fields))
    assert (got["patient"], got["recording"], got["startdate"]) == expected


def test_census_v1_truncated(census) -> None:
    assert census.classify_edf_header_in_ram(b"0" * 183) == {"status": "truncated"}


def test_census_v1_scans_tsv_known_defect(census) -> None:
    """Pinned, not endorsed: census-v1 misses BIDS datetimes, so its '0 / 154 ISO acq_time' is not a measurement."""
    assert census.classify_scans_tsv_in_ram("filename\tacq_time\nx.edf\t2024-03-15T09:30:00\n") == "acq_time_na_or_masked"
    assert census.classify_scans_tsv_in_ram("filename\tacq_time\nx.edf\t2024-03-15\n") == "has_iso_acq_time"


def test_published_census_json_is_consistent() -> None:
    d = json.loads((ROOT / "results/openneuro_census_summary.json").read_text())
    e = d["edf_bdf_binary_headers"]
    assert d["zero_retention_mode"] is True
    assert d["datasets"]["unique_total"] == 560 and e["datasets_with_edf_bdf"] == 150
    for group in e["file_level"].values():
        assert sum(group.values()) == e["files_scanned"] == 731
    assert e["dataset_level_at_least_one_file"] == {
        "edfplus_birthdate_present": 27, "non_placeholder_patient": 75,
        "non_placeholder_recording": 112, "plausible_unmasked_date": 119}
    v = d["brainvision_vmrk"]
    assert (v["datasets_with_brainvision"], v["vmrk_files_scanned"], v["files_with_embedded_timestamp"],
            v["datasets_with_embedded_timestamp"]) == (161, 755, 371, 75)
    assert sum(d["bids_scans_tsv"].values()) == 154
    assert "has_iso_acq_time" not in d["bids_scans_tsv"]
