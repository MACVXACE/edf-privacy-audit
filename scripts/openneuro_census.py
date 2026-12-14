#!/usr/bin/env python3
"""
OpenNeuro Binary-Layer Electrophysiology Privacy Census (Zero-Retention).

Audits public EEG and iEEG datasets on OpenNeuro via unauthenticated GraphQL
and S3 HTTP Range requests. Classifies metadata strictly in RAM and outputs
aggregate-only metrics to JSON. Never writes raw header strings or PHI to disk.
"""

import argparse
import asyncio
import datetime as dt
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
import httpx

GRAPHQL_URL = "https://openneuro.org/crn/graphql"
S3_BASE = "https://s3.amazonaws.com/openneuro.org"
S3_NS = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}

# Strict regexes for in-RAM classification (never logged)
PLACEHOLDER_DATES = {"01.01.85", "01.01.00", "00.00.00", "01.01.01", "85.01.01"}
EDF_DATE_RE = re.compile(r"^(0[1-9]|[12]\d|3[01])\.(0[1-9]|1[0-2])\.\d{2}$")
EDFPLUS_DOB_RE = re.compile(
    r"^(0[1-9]|[12]\d|3[01])-(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)-(19|20)\d{2}$",
    re.IGNORECASE,
)
VMRK_TIMESTAMP_RE = re.compile(r"New Segment,,\d+,\d+,\d+,((?:19|20)\d{12,})")
VMRK_COMMENT_RE = re.compile(r"^Mk\d+=Comment,", re.MULTILINE)
ISO_DATE_RE = re.compile(r"\b(19|20)\d{2}-\d{2}-\d{2}\b")

GRAPHQL_QUERY = """
query ($modality: String, $first: Int, $after: String) {
  datasets(modality: $modality, first: $first, after: $after) {
    edges {
      node {
        id
      }
    }
    pageInfo {
      hasNextPage
      endCursor
    }
  }
}
"""


async def fetch_all_dataset_ids(
    client: httpx.AsyncClient, modalities: list[str], limit: int
) -> dict[str, list[str]]:
    """Paginate OpenNeuro GraphQL API for all public datasets in target modalities."""
    result: dict[str, list[str]] = {}
    for mod in modalities:
        ids: list[str] = []
        cursor: str | None = None
        while True:
            page_size = 100
            if limit > 0:
                remaining = limit - len(ids)
                if remaining <= 0:
                    break
                page_size = min(100, remaining)

            resp = await client.post(
                GRAPHQL_URL,
                json={
                    "query": GRAPHQL_QUERY,
                    "variables": {"modality": mod, "first": page_size, "after": cursor},
                },
                timeout=30.0,
            )
            resp.raise_for_status()
            payload = resp.json()
            conn = payload.get("data", {}).get("datasets") or {}
            edges = conn.get("edges") or []
            for edge in edges:
                node = (edge or {}).get("node") or {}
                ds_id = node.get("id")
                if ds_id:
                    ids.append(ds_id)

            page_info = conn.get("pageInfo") or {}
            if not page_info.get("hasNextPage") or not page_info.get("endCursor") or not edges:
                break
            cursor = page_info["endCursor"]
        result[mod] = list(dict.fromkeys(ids))
    return result


async def s3_get_with_retry(
    client: httpx.AsyncClient, url: str, headers: dict[str, str] | None = None, retries: int = 3
) -> httpx.Response:
    for attempt in range(retries):
        try:
            r = await client.get(url, headers=headers, timeout=25.0)
            if r.status_code in (200, 206):
                return r
            if r.status_code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                await asyncio.sleep(0.5 * (2**attempt))
                continue
            r.raise_for_status()
        except (httpx.TimeoutException, httpx.TransportError):
            if attempt == retries - 1:
                raise
            await asyncio.sleep(0.5 * (2**attempt))
    raise RuntimeError("Unreachable retry state")


def classify_edf_header_in_ram(raw: bytes) -> dict[str, str]:
    """Classify EDF/BDF bytes 8-175 strictly in RAM. Returns category labels only."""
    if len(raw) < 184:
        return {"status": "truncated"}

    patient = raw[8:88].decode("latin-1", errors="replace").strip()
    recording = raw[88:168].decode("latin-1", errors="replace").strip()
    startdate = raw[168:176].decode("latin-1", errors="replace").strip()

    # 1. Patient field (bytes 8-87)
    p_tokens = patient.split()
    if not patient or all(t.upper() in {"X", "NONE", "ANON", "ANONYMOUS", "0"} for t in p_tokens):
        patient_cls = "compliant_placeholder"
    elif len(p_tokens) >= 3 and any(EDFPLUS_DOB_RE.match(t) for t in p_tokens[:4]):
        patient_cls = "edfplus_birthdate_present"
    else:
        patient_cls = "non_placeholder_patient_string"

    # 2. Recording field (bytes 88-167)
    r_tokens = recording.split()
    if not recording or all(t.upper() in {"STARTDATE", "X", "NONE", "0"} for t in r_tokens):
        recording_cls = "compliant_placeholder"
    elif any(EDFPLUS_DOB_RE.match(t) for t in r_tokens[:3]):
        recording_cls = "edfplus_recording_startdate_present"
    else:
        recording_cls = "non_placeholder_provenance"

    # 3. Startdate field (bytes 168-175)
    if startdate in PLACEHOLDER_DATES or not startdate:
        date_cls = "placeholder_date"
    elif EDF_DATE_RE.match(startdate):
        date_cls = "plausible_unmasked_date"
    else:
        date_cls = "malformed_date"

    return {
        "status": "ok",
        "patient": patient_cls,
        "recording": recording_cls,
        "startdate": date_cls,
    }


def classify_vmrk_in_ram(text: str) -> dict[str, bool]:
    """Check BrainVision .vmrk for embedded New Segment timestamps and Comment markers."""
    return {
        "has_embedded_timestamp": bool(VMRK_TIMESTAMP_RE.search(text)),
        "has_comment_marker": bool(VMRK_COMMENT_RE.search(text)),
    }


def classify_scans_tsv_in_ram(text: str) -> str:
    """Check BIDS *_scans.tsv for non-n/a acq_time ISO dates."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        return "empty_or_header_only"
    headers = [h.strip().lower() for h in lines[0].split("\t")]
    if "acq_time" not in headers:
        return "no_acq_time_column"
    idx = headers.index("acq_time")
    for ln in lines[1:25]:
        cols = ln.split("\t")
        if idx < len(cols) and ISO_DATE_RE.search(cols[idx]):
            return "has_iso_acq_time"
    return "acq_time_na_or_masked"


async def audit_dataset(
    client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
    ds_id: str,
    files_per_ds: int,
) -> dict:
    async with sem:
        out = {
            "list_error": False,
            "formats": set(),
            "edf_files": [],
            "vmrk_files": [],
            "scans_tsv": None,
            "fetch_errors": 0,
        }
        try:
            list_url = f"{S3_BASE}/?list-type=2&prefix={ds_id}/&max-keys=500"
            r = await s3_get_with_retry(client, list_url)
            root = ET.fromstring(r.text)
            keys = [el.text for el in root.findall("s3:Contents/s3:Key", S3_NS) if el.text]
        except Exception:
            out["list_error"] = True
            return out

        edf_keys = [k for k in keys if k.lower().endswith((".edf", ".bdf"))]
        vmrk_keys = [k for k in keys if k.lower().endswith(".vmrk")]
        vhdr_keys = [k for k in keys if k.lower().endswith(".vhdr")]
        set_keys = [k for k in keys if k.lower().endswith(".set")]
        scans_keys = [k for k in keys if k.lower().endswith("_scans.tsv")]

        if edf_keys:
            out["formats"].add("edf_bdf")
        if vhdr_keys or vmrk_keys:
            out["formats"].add("brainvision")
        if set_keys:
            out["formats"].add("eeglab_set")
        if scans_keys:
            out["formats"].add("has_scans_tsv")

        # 1. EDF/BDF 256-byte range scans
        for key in edf_keys[:files_per_ds]:
            try:
                r = await s3_get_with_retry(
                    client, f"{S3_BASE}/{key}", headers={"Range": "bytes=0-255"}
                )
                res = classify_edf_header_in_ram(r.content[:256])
                del r
                if res["status"] == "ok":
                    out["edf_files"].append(res)
                else:
                    out["fetch_errors"] += 1
            except Exception:
                out["fetch_errors"] += 1

        # 2. BrainVision .vmrk 8KB range scans
        for key in vmrk_keys[:files_per_ds]:
            try:
                r = await s3_get_with_retry(
                    client, f"{S3_BASE}/{key}", headers={"Range": "bytes=0-8191"}
                )
                res = classify_vmrk_in_ram(r.text)
                del r
                out["vmrk_files"].append(res)
            except Exception:
                out["fetch_errors"] += 1

        # 3. BIDS *_scans.tsv 8KB range scan (first file)
        if scans_keys:
            try:
                r = await s3_get_with_retry(
                    client, f"{S3_BASE}/{scans_keys[0]}", headers={"Range": "bytes=0-8191"}
                )
                out["scans_tsv"] = classify_scans_tsv_in_ram(r.text)
                del r
            except Exception:
                out["fetch_errors"] += 1

        return out


async def run_census(args: argparse.Namespace) -> None:
    modalities = [m.strip() for m in args.modalities.split(",") if m.strip()]
    limits = httpx.Limits(max_connections=args.concurrency, max_keepalive_connections=args.concurrency)
    sem = asyncio.Semaphore(args.concurrency)

    async with httpx.AsyncClient(limits=limits, follow_redirects=True) as client:
        print(f"Enumerating OpenNeuro datasets for modalities={modalities} (limit={args.limit or 'ALL'})...")
        mod_map = await fetch_all_dataset_ids(client, modalities, args.limit)
        all_ids = list(dict.fromkeys(ds_id for ids in mod_map.values() for ds_id in ids))
        print(
            f"Found {len(all_ids)} unique datasets "
            f"({', '.join(f'{m}: {len(v)}' for m, v in mod_map.items())}). Scanning..."
        )

        tasks = [audit_dataset(client, sem, ds_id, args.files_per_ds) for ds_id in all_ids]
        results = await asyncio.gather(*tasks)

    # Aggregate strictly without dataset IDs or raw strings
    format_ds_counts = Counter()
    edf_patient_files = Counter()
    edf_recording_files = Counter()
    edf_date_files = Counter()
    edf_ds_any_dob = 0
    edf_ds_any_non_placeholder_patient = 0
    edf_ds_any_non_placeholder_rec = 0
    edf_ds_any_unmasked_date = 0

    vmrk_files_scanned = 0
    vmrk_timestamp_files = 0
    vmrk_comment_files = 0
    vmrk_ds_any_timestamp = 0

    scans_tsv_counts = Counter()
    list_errors = 0
    fetch_errors = 0

    for res in results:
        if res["list_error"]:
            list_errors += 1
            continue
        fetch_errors += res["fetch_errors"]
        for fmt in res["formats"]:
            format_ds_counts[fmt] += 1

        if res["edf_files"]:
            for f in res["edf_files"]:
                edf_patient_files[f["patient"]] += 1
                edf_recording_files[f["recording"]] += 1
                edf_date_files[f["startdate"]] += 1
            if any(f["patient"] == "edfplus_birthdate_present" for f in res["edf_files"]):
                edf_ds_any_dob += 1
            if any(f["patient"] != "compliant_placeholder" for f in res["edf_files"]):
                edf_ds_any_non_placeholder_patient += 1
            if any(f["recording"] != "compliant_placeholder" for f in res["edf_files"]):
                edf_ds_any_non_placeholder_rec += 1
            if any(f["startdate"] == "plausible_unmasked_date" for f in res["edf_files"]):
                edf_ds_any_unmasked_date += 1

        if res["vmrk_files"]:
            vmrk_files_scanned += len(res["vmrk_files"])
            vmrk_timestamp_files += sum(1 for v in res["vmrk_files"] if v["has_embedded_timestamp"])
            vmrk_comment_files += sum(1 for v in res["vmrk_files"] if v["has_comment_marker"])
            if any(v["has_embedded_timestamp"] for v in res["vmrk_files"]):
                vmrk_ds_any_timestamp += 1

        if res["scans_tsv"]:
            scans_tsv_counts[res["scans_tsv"]] += 1

    summary = {
        "census_timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "zero_retention_mode": True,
        "parameters": {
            "modalities": modalities,
            "limit_per_modality": args.limit,
            "files_per_dataset": args.files_per_ds,
        },
        "datasets": {
            "by_modality": {m: len(v) for m, v in mod_map.items()},
            "unique_total": len(all_ids),
            "list_errors": list_errors,
            "format_presence": dict(format_ds_counts),
        },
        "edf_bdf_binary_headers": {
            "datasets_with_edf_bdf": format_ds_counts["edf_bdf"],
            "files_scanned": sum(edf_patient_files.values()),
            "fetch_errors": fetch_errors,
            "file_level": {
                "patient_bytes_8_87": dict(edf_patient_files),
                "recording_bytes_88_167": dict(edf_recording_files),
                "startdate_bytes_168_175": dict(edf_date_files),
            },
            "dataset_level_at_least_one_file": {
                "edfplus_birthdate_present": edf_ds_any_dob,
                "non_placeholder_patient": edf_ds_any_non_placeholder_patient,
                "non_placeholder_recording": edf_ds_any_non_placeholder_rec,
                "plausible_unmasked_date": edf_ds_any_unmasked_date,
            },
        },
        "brainvision_vmrk": {
            "datasets_with_brainvision": format_ds_counts["brainvision"],
            "vmrk_files_scanned": vmrk_files_scanned,
            "files_with_embedded_timestamp": vmrk_timestamp_files,
            "files_with_comment_marker": vmrk_comment_files,
            "datasets_with_embedded_timestamp": vmrk_ds_any_timestamp,
        },
        "bids_scans_tsv": dict(scans_tsv_counts),
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("\n=== CENSUS COMPLETE (AGGREGATE ONLY — ZERO RAW HEADERS STORED) ===")
    print(json.dumps(summary, indent=2))
    print(f"\nSaved aggregate report to: {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-retention OpenNeuro EEG/iEEG privacy census.")
    parser.add_argument("--modalities", default="eeg,ieeg", help="Comma-separated OpenNeuro modalities")
    parser.add_argument("--limit", type=int, default=0, help="Max datasets per modality (0 = ALL)")
    parser.add_argument("--files-per-ds", type=int, default=3, help="Max files per format per dataset")
    parser.add_argument("--concurrency", type=int, default=16, help="Concurrent HTTP requests")
    parser.add_argument("--output", default="results/openneuro_census_summary.json", help="Aggregate JSON path")
    args = parser.parse_args()
    asyncio.run(run_census(args))


if __name__ == "__main__":
    main()
