#!/usr/bin/env python3
"""
Zero-retention HTTP-Range pilot audit of OpenNeuro public EEG datasets.
Reads ONLY bytes 0-255 of EDF/BDF files in RAM. Never logs or writes raw headers.
"""

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
import requests

GRAPHQL_URL = "https://openneuro.org/crn/graphql"
S3_BASE = "https://s3.amazonaws.com/openneuro.org"
S3_NS = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}

PLACEHOLDER_DATES = {"01.01.85", "01.01.00", "00.00.00", "01.01.01", "85.01.01"}
DATE_RE = re.compile(r"^\d{2}\.\d{2}\.\d{2}$")

FALLBACK_DATASETS = [
    "ds002778", "ds003490", "ds003523", "ds003775", "ds004148",
    "ds004504", "ds004584", "ds004621", "ds004745", "ds005114",
]


def fetch_eeg_dataset_ids(limit: int = 25) -> list[str]:
    query = """
    query ($first: Int) {
      datasets(first: $first, modality: "eeg") {
        edges {
          node {
            id
          }
        }
      }
    }
    """
    try:
        r = requests.post(
            GRAPHQL_URL,
            json={"query": query, "variables": {"first": limit}},
            timeout=20,
        )
        r.raise_for_status()
        data = r.json()
        edges = data.get("data", {}).get("datasets", {}).get("edges", [])
        ids = [e["node"]["id"] for e in edges if e and e.get("node", {}).get("id")]
        if ids:
            return ids[:limit]
        print(f"[warn] GraphQL returned empty/unexpected payload: {data.get('errors')}", file=sys.stderr)
    except Exception as exc:
        print(f"[warn] GraphQL failed ({exc}); using fallback EEG dataset list.", file=sys.stderr)
    return FALLBACK_DATASETS[:limit]


def list_dataset_files(ds_id: str, max_keys: int = 250) -> list[str]:
    url = f"{S3_BASE}/?list-type=2&prefix={ds_id}/&max-keys={max_keys}"
    r = requests.get(url, timeout=20)
    r.raise_for_status()
    root = ET.fromstring(r.text)
    return [el.text for el in root.findall("s3:Contents/s3:Key", S3_NS) if el.text]


def fetch_header_256(key: str) -> bytes:
    url = f"{S3_BASE}/{key}"
    r = requests.get(url, headers={"Range": "bytes=0-255"}, timeout=20)
    if r.status_code not in (200, 206):
        raise RuntimeError(f"HTTP {r.status_code}")
    return r.content[:256]


def classify_header_in_ram(raw: bytes) -> dict[str, str]:
    """Classify EDF/BDF bytes 8-175 strictly in RAM. Returns only category labels."""
    if len(raw) < 184:
        return {"status": "truncated"}

    patient = raw[8:88].decode("latin-1", errors="replace").strip()
    recording = raw[88:168].decode("latin-1", errors="replace").strip()
    startdate = raw[168:176].decode("latin-1", errors="replace").strip()

    p_tokens = patient.split()
    if not patient or all(t.upper() in {"X", "NONE", "ANON", "ANONYMOUS", "0"} for t in p_tokens):
        patient_cls = "compliant_placeholder"
    elif len(p_tokens) >= 4 and p_tokens[2].upper() != "X":
        patient_cls = "non_placeholder_with_birthdate_slot"
    else:
        patient_cls = "non_placeholder_other"

    r_tokens = recording.split()
    if not recording or all(t.upper() in {"STARTDATE", "X", "NONE", "0"} for t in r_tokens):
        recording_cls = "compliant_placeholder"
    else:
        recording_cls = "non_placeholder_provenance"

    if startdate in PLACEHOLDER_DATES or not startdate:
        date_cls = "placeholder_date"
    elif DATE_RE.match(startdate):
        date_cls = "plausible_unmasked_date"
    else:
        date_cls = "malformed_date"

    return {
        "status": "ok",
        "patient": patient_cls,
        "recording": recording_cls,
        "startdate": date_cls,
    }


def main():
    parser = argparse.ArgumentParser(description="Zero-retention OpenNeuro EDF/BDF pilot.")
    parser.add_argument("--limit", type=int, default=25, help="Number of EEG datasets to sample")
    parser.add_argument("--files-per-ds", type=int, default=2, help="Max EDF/BDF files per dataset")
    args = parser.parse_args()

    ds_ids = fetch_eeg_dataset_ids(args.limit)
    print(f"Sampling {len(ds_ids)} OpenNeuro EEG datasets (zero-retention, 256 bytes/file)...\n")

    format_counts = Counter()
    patient_counts = Counter()
    recording_counts = Counter()
    date_counts = Counter()
    scanned_files = 0
    datasets_with_edf = 0
    errors = 0

    for ds_id in ds_ids:
        try:
            keys = list_dataset_files(ds_id)
        except Exception as e:
            if errors == 0:
                print(f"[first list error on {ds_id}] {type(e).__name__}: {e}", file=sys.stderr)
            errors += 1
            continue

        edf_keys = [k for k in keys if k.lower().endswith((".edf", ".bdf"))]
        vhdr_keys = [k for k in keys if k.lower().endswith(".vhdr")]
        set_keys = [k for k in keys if k.lower().endswith(".set")]

        if edf_keys:
            format_counts["has_edf_bdf"] += 1
            datasets_with_edf += 1
        if vhdr_keys:
            format_counts["has_brainvision"] += 1
        if set_keys:
            format_counts["has_eeglab_set"] += 1

        for key in edf_keys[: args.files_per_ds]:
            try:
                raw = fetch_header_256(key)
                res = classify_header_in_ram(raw)
                del raw
                if res["status"] == "ok":
                    scanned_files += 1
                    patient_counts[res["patient"]] += 1
                    recording_counts[res["recording"]] += 1
                    date_counts[res["startdate"]] += 1
                else:
                    errors += 1
            except Exception as e:
                if errors == 0:
                    print(f"[first fetch error on {ds_id}] {type(e).__name__}: {e}", file=sys.stderr)
                errors += 1

    print("=== PILOT SUMMARY (AGGREGATE ONLY — ZERO RAW HEADERS STORED) ===")
    print(f"Datasets queried:       {len(ds_ids)}")
    print(f"Datasets with EDF/BDF:  {datasets_with_edf}")
    print(f"Format presence:        {dict(format_counts)}")
    print(f"EDF/BDF headers read:   {scanned_files} (errors: {errors})\n")
    print(f"Patient field (8-87):   {dict(patient_counts)}")
    print(f"Recording (88-167):     {dict(recording_counts)}")
    print(f"Startdate (168-175):    {dict(date_counts)}")


if __name__ == "__main__":
    main()
