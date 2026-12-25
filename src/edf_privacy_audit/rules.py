"""Ruleset ``epa-2.1``: the one set of privacy rules shared by ``scan``, ``databom`` and ``scrub``.

The web engine (``web/src/engine/rules.ts``) mirrors this module line for line; the parity corpus checks that
both give identical results. The OpenNeuro census classifier in ``scripts/openneuro_census.py`` is NOT this
ruleset: it is frozen as ``census-v1`` (the v2.0 DataBOM rules) so published census numbers never change.

All checks run on bytes with ASCII-only patterns, so results do not depend on locale or Unicode tables.
"""

from __future__ import annotations

import datetime
import re

RULESET = "epa-2.1"

#: Tokens that count as an anonymised placeholder (compared after ASCII upper-casing).
PLACEHOLDER_TOKENS = frozenset(
    {b"X", b"XX", b"XXX", b"XXXX", b"0", b"00", b"NONE", b"N/A", b"ANON", b"ANONYMOUS", b"ANONYMIZED"}
)
#: The EDF+ spec's clipping date for unknown start dates.
SPEC_SENTINEL_DATES = frozenset({b"01.01.85"})
#: Placeholder dates written by common anonymisers (01.01.00: mne export; 01.01.01: Prerau toolbox).
TOOL_SENTINEL_DATES = frozenset({b"01.01.00", b"01.01.01", b"00.00.00", b"xx.xx.xx", b"XX.XX.XX", b""})
SAFE_RESERVED = frozenset({b"", b"EDF+C", b"EDF+D", b"BDF+C", b"BDF+D", b"24BIT"})

DOB_RE = re.compile(rb"(0[1-9]|[12][0-9]|3[01])-(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)-(19|20)[0-9]{2}", re.I)
STARTDATE_RE = re.compile(rb"([0-9]{2})\.([0-9]{2})\.([0-9]{2}|yy)")
DATE_LIKE_RE = re.compile(
    rb"\b[0-9]{1,2}-(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)-[0-9]{4}\b"
    rb"|\b[0-9]{2}\.[0-9]{2}\.[0-9]{2}(?:[0-9]{2})?\b"
    rb"|(?<![0-9])(?:19|20)[0-9]{2}-[0-9]{2}-[0-9]{2}(?![0-9])",
    re.I,
)
VMRK_TIMESTAMP_RE = re.compile(rb"New Segment,,[0-9]+,[0-9]+,[0-9]+,(?:19|20)[0-9]{12}")
VMRK_COMMENT_RE = re.compile(rb"Mk[0-9]+=Comment,")
#: Digit lookarounds instead of \b, so the BIDS form 2024-03-15T09:30:00 matches ('T' is a word character).
ISO_DATE_RE = re.compile(rb"(?<![0-9])(?:19|20)[0-9]{2}-[0-9]{2}-[0-9]{2}(?![0-9])")

# ---------------------------------------------------------------------------------------------- code registry
#: scan code -> (severity, DataBOM code or None, integrity?)
CODES: dict[str, tuple[str, str | None, bool]] = {
    "PATIENT_ID_NOT_SCRUBBED": ("high", None, False),  # DataBOM code depends on the birthdate check
    "RECORDING_ID_NOT_SCRUBBED": ("high", None, False),
    "REAL_STARTDATE": ("high", "plausible_unmasked_startdate", False),
    "MALFORMED_STARTDATE": ("medium", "malformed_startdate", False),
    "NONSTANDARD_RESERVED": ("medium", "nonstandard_reserved", False),
    "NONSTANDARD_SIGNAL_RESERVED": ("medium", "signal_reserved_not_blank", False),
    "SIGNAL_HEADER_DATE": ("high", "signal_header_date", False),
    "HEADER_NON_ASCII": ("medium", "header_non_ascii", False),
    "NON_EMPTY_TAL_ANNOTATIONS": ("high", "tal_free_text_present", False),
    "TAL_NON_UTF8": ("high", "tal_non_utf8", False),
    "TAL_MALFORMED": ("high", "tal_malformed", True),
    "TAL_GARBAGE_AFTER_PADDING": ("high", "tal_malformed", False),
    "TIMEKEEPING_TAL_MISSING": ("high", "edfplus_timekeeping_invalid", True),
    "NON_MONOTONIC_RECORD_ONSETS": ("high", "edfplus_timekeeping_invalid", True),
    "UNKNOWN_VERSION_FIELD": ("high", "unknown_version_field", True),
    "HEADER_GEOMETRY_MISMATCH": ("high", "geometry_mismatch", True),
    "RECORD_COUNT_MISMATCH": ("high", "geometry_mismatch", True),
    "NREC_UNKNOWN": ("medium", "nrec_unknown", True),
}
INTEGRITY_CODES = frozenset(c for c, (_, _, i) in CODES.items() if i)


def tokens(field: bytes) -> list[bytes]:
    return field.split()  # ASCII whitespace only


def is_placeholder_tokens(toks: list[bytes]) -> bool:
    return all(t.upper() in PLACEHOLDER_TOKENS for t in toks)


def classify_patient(field: bytes) -> str | None:
    """None when clean, else the DataBOM code (``edfplus_birthdate_present`` / ``non_placeholder_patient_string``)."""
    toks = tokens(field)
    if is_placeholder_tokens(toks):
        return None
    if len(toks) >= 3 and any(DOB_RE.fullmatch(t) for t in toks[:4]):
        return "edfplus_birthdate_present"
    return "non_placeholder_patient_string"


def classify_recording(field: bytes) -> str | None:
    toks = tokens(field)
    rest = toks[1:] if toks and toks[0].upper() == b"STARTDATE" else toks
    if is_placeholder_tokens(rest):
        return None
    if any(DOB_RE.fullmatch(t) for t in toks[:3]):
        return "edfplus_recording_startdate_present"
    return "non_placeholder_recording_provenance"


def classify_startdate(field: bytes) -> str:
    """One of ``spec_sentinel``, ``tool_sentinel``, ``plausible``, ``post_2084``, ``malformed``."""
    sd = field.strip(b" ")
    if sd in SPEC_SENTINEL_DATES:
        return "spec_sentinel"
    if sd in TOOL_SENTINEL_DATES:
        return "tool_sentinel"
    m = STARTDATE_RE.fullmatch(sd)
    if not m:
        return "malformed"
    d, mo, yy = m.groups()
    if yy == b"yy":
        year = 2000  # leap year: any real day/month in the post-2084 form is accepted
    else:
        y = int(yy)
        year = 1900 + y if y >= 85 else 2000 + y
    try:
        datetime.date(year, int(mo), int(d))
    except ValueError:
        return "malformed"
    return "post_2084" if yy == b"yy" else "plausible"


def reserved_ok(field: bytes) -> bool:
    return field.rstrip(b" ") in SAFE_RESERVED


def non_ascii(field: bytes) -> bool:
    """True if a header field has a byte outside printable ASCII 32-126 (EDF spec)."""
    return any(b < 32 or b > 126 for b in field)


def vmrk_line_codes(line: bytes) -> set[str]:
    out = set()
    if VMRK_TIMESTAMP_RE.search(line):
        out.add("vmrk_embedded_timestamp")
    if line.startswith(b"Mk") and VMRK_COMMENT_RE.match(line):
        out.add("vmrk_comment_marker_present")
    return out
