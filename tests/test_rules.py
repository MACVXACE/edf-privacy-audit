"""epa-2.1 rule tables: sentinel unification and bounded-time regexes."""

from __future__ import annotations

import time

import pytest

from edf_privacy_audit import rules


@pytest.mark.parametrize(
    "value,cls",
    [
        (b"01.01.85", "spec_sentinel"),
        (b"01.01.00", "tool_sentinel"),
        (b"01.01.01", "tool_sentinel"),  # prerau output: v2.0.2 scan flagged it, databom passed it
        (b"xx.xx.xx", "tool_sentinel"),  # v2.0.2 databom flagged it as malformed, scan passed it
        (b"        ", "tool_sentinel"),
        (b"02.03.02", "plausible"),
        (b"29.02.00", "plausible"),
        (b"14.03.yy", "post_2084"),
        (b"85.01.01", "malformed"),  # v2.0.2 databom treated it as a placeholder
        (b"31.02.99", "malformed"),
        (b"1.1.85  ", "malformed"),
    ],
)
def test_startdate_classes(value: bytes, cls: str) -> None:
    assert rules.classify_startdate(value) == cls


def test_placeholder_tokens_are_the_union_of_v2_sets() -> None:
    for tok in (b"X", b"xx", b"ANON", b"anonymized", b"N/A", b"none", b"0", b"00"):
        assert rules.classify_patient(tok + b" X X X") is None
    assert rules.classify_patient(b"X F X X") == "non_placeholder_patient_string"  # sex kept: still flagged
    assert rules.classify_patient(b"P1 F 02-MAY-1951 Doe") == "edfplus_birthdate_present"
    assert rules.classify_recording(b"Startdate X X X X") is None
    assert rules.classify_recording(b"startdate x") is None
    assert rules.classify_recording(b"Startdate 02-MAR-2002 X X X") == "edfplus_recording_startdate_present"
    assert rules.classify_recording(b"HOSP-99 TECH-A") == "non_placeholder_recording_provenance"


def test_iso_regex_matches_bids_datetime() -> None:
    # v2.0.2 (and the frozen census-v1 classifier) used \b...\b, which never matches 2024-03-15T09:30:00.
    assert rules.ISO_DATE_RE.search(b"2024-03-15T09:30:00")
    assert rules.ISO_DATE_RE.search(b"2024-03-15")
    assert not rules.ISO_DATE_RE.search(b"12024-03-150")
    assert rules.DATE_LIKE_RE.search(b"HP:0.1Hz 2024-11-12T08")


@pytest.mark.parametrize("name", ["DOB_RE", "STARTDATE_RE", "DATE_LIKE_RE", "VMRK_TIMESTAMP_RE",
                                  "VMRK_COMMENT_RE", "ISO_DATE_RE"])
def test_regexes_run_in_bounded_time_on_1mib_adversarial_input(name: str) -> None:
    pat = getattr(rules, name)
    for adversarial in (b"1-" * 524288, b"0" * 1048576, b"New Segment,,1,1,1," + b"1," * 524000,
                        b"Mk" + b"1" * 1048576, b"20" * 524288, b"01-JAN-" * 149796):
        t0 = time.perf_counter()
        pat.search(adversarial)
        pat.fullmatch(adversarial)
        assert time.perf_counter() - t0 < 2.0, name
