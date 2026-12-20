"""
CycloneDX 1.7 Clinical DataBOM Emitter (Zero-Retention).

Hashes audited electrophysiology files (SHA-256), classifies binary/sidecar
privacy surfaces strictly in RAM, and emits a verifiable CycloneDX 1.7 JSON
manifest with explicit residual unverified attack surface declarations.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Any

PLACEHOLDER_DATES = {"01.01.85", "01.01.00", "00.00.00", "01.01.01", "85.01.01"}
EDF_DATE_RE = re.compile(r"^(0[1-9]|[12]\d|3[01])\.(0[1-9]|1[0-2])\.\d{2}$")
EDFPLUS_DOB_RE = re.compile(
    r"^(0[1-9]|[12]\d|3[01])-(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)-(19|20)\d{2}$",
    re.IGNORECASE,
)
VMRK_TIMESTAMP_RE = re.compile(r"New Segment,,\d+,\d+,\d+,((?:19|20)\d{12,})")
VMRK_COMMENT_RE = re.compile(r"^Mk\d+=Comment,", re.MULTILINE)
ISO_DATE_RE = re.compile(r"\b(19|20)\d{2}-\d{2}-\d{2}\b")

SUPPORTED_SUFFIXES = (".edf", ".bdf", ".vmrk", ".vhdr", "_scans.tsv", "_events.tsv")

RESIDUAL_UNVERIFIED_SURFACES = [
    "raw_waveform_biometrics_reidentification",
    "unparsed_binary_annotation_channels_beyond_fixed_header",
    "tabular_quasi_identifiers_participants_tsv",
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _audit_edf_bdf_in_ram(path: Path) -> tuple[str, list[str], str]:
    with path.open("rb") as f:
        raw = f.read(256)
    if len(raw) < 184:
        return "fail", ["truncated_header"], "0-255"

    patient = raw[8:88].decode("latin-1", errors="replace").strip()
    recording = raw[88:168].decode("latin-1", errors="replace").strip()
    startdate = raw[168:176].decode("latin-1", errors="replace").strip()
    del raw

    findings: list[str] = []

    p_tokens = patient.split()
    if patient and not all(t.upper() in {"X", "NONE", "ANON", "ANONYMOUS", "0"} for t in p_tokens):
        if len(p_tokens) >= 3 and any(EDFPLUS_DOB_RE.match(t) for t in p_tokens[:4]):
            findings.append("edfplus_birthdate_present")
        else:
            findings.append("non_placeholder_patient_string")

    r_tokens = recording.split()
    if recording and not all(t.upper() in {"STARTDATE", "X", "NONE", "0"} for t in r_tokens):
        if any(EDFPLUS_DOB_RE.match(t) for t in r_tokens[:3]):
            findings.append("edfplus_recording_startdate_present")
        else:
            findings.append("non_placeholder_recording_provenance")

    if startdate and startdate not in PLACEHOLDER_DATES:
        if EDF_DATE_RE.match(startdate):
            findings.append("plausible_unmasked_startdate")
        else:
            findings.append("malformed_startdate")

    status = "fail" if findings else "pass"
    return status, findings, "0-255"


def _audit_vmrk_in_ram(path: Path) -> tuple[str, list[str], str]:
    text = path.read_bytes()[:8192].decode("utf-8", errors="replace")
    findings: list[str] = []
    if VMRK_TIMESTAMP_RE.search(text):
        findings.append("vmrk_embedded_timestamp")
    if VMRK_COMMENT_RE.search(text):
        findings.append("vmrk_comment_marker_present")
    del text
    status = "fail" if findings else "pass"
    return status, findings, "0-8191"


def _audit_scans_tsv_in_ram(path: Path) -> tuple[str, list[str], str]:
    text = path.read_bytes()[:8192].decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    del text
    findings: list[str] = []
    if len(lines) >= 2:
        headers = [h.strip().lower() for h in lines[0].split("\t")]
        if "acq_time" in headers:
            idx = headers.index("acq_time")
            for ln in lines[1:]:
                cols = ln.split("\t")
                if idx < len(cols) and ISO_DATE_RE.search(cols[idx]):
                    findings.append("scans_tsv_iso_acq_time")
                    break
    status = "fail" if findings else "pass"
    return status, findings, "0-8191"


def _iter_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for p in sorted(target.rglob("*")):
        if p.is_file() and p.name.lower().endswith(SUPPORTED_SUFFIXES):
            files.append(p)
    return files


def generate_databom(
    target_path: str | Path,
    *,
    dataset_name: str | None = None,
    tool_version: str = "2.0.1",
) -> dict[str, Any]:
    """Generate a zero-retention CycloneDX 1.7 DataBOM manifest for a file or BIDS directory.

    Every ``.edf``, ``.bdf``, ``.vmrk``, ``.vhdr``, ``*_scans.tsv`` and ``*_events.tsv`` file under
    ``target_path`` becomes one ``data`` component with its SHA-256 hash and a privacy
    classification. Checked: EDF/BDF bytes 0-255 (patient, recording, startdate), the first
    8 KiB of ``.vmrk`` markers and of ``*_scans.tsv`` (``acq_time``). ``.vhdr`` and
    ``*_events.tsv`` are hashed only. Raw field text is classified in memory and never
    written to the manifest; only finding codes are.

    Args:
        target_path: A single file or a dataset directory (searched recursively).
        dataset_name: Name for ``metadata.component.name``; defaults to the directory name.
        tool_version: Version recorded in ``metadata.tools``.

    Returns:
        The manifest as a JSON-serialisable dict. ``metadata.properties`` holds
        ``edf-privacy-audit:overall_status`` (``"pass"``/``"fail"``) and per-status file counts.
    """
    root = Path(target_path).resolve()
    files = _iter_target_files(root)
    base_dir = root if root.is_dir() else root.parent

    components: list[dict[str, Any]] = []
    passed = 0
    failed = 0

    for fp in files:
        rel = fp.relative_to(base_dir).as_posix()
        low = fp.name.lower()

        if low.endswith((".edf", ".bdf")):
            status, findings, byte_range = _audit_edf_bdf_in_ram(fp)
            fmt = "EDF/BDF"
        elif low.endswith(".vmrk"):
            status, findings, byte_range = _audit_vmrk_in_ram(fp)
            fmt = "BrainVision-VMRK"
        elif low.endswith("_scans.tsv"):
            status, findings, byte_range = _audit_scans_tsv_in_ram(fp)
            fmt = "BIDS-Scans-TSV"
        else:
            status, findings, byte_range = "pass", [], "metadata-hash-only"
            fmt = "Electrophysiology-Sidecar"

        if status == "pass":
            passed += 1
        else:
            failed += 1

        digest = _sha256_file(fp)
        components.append(
            {
                "type": "data",
                "bom-ref": f"file:{rel}",
                "name": rel,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "data": [
                    {
                        "type": "dataset",
                        "name": fp.name,
                        "classification": "clinical-electrophysiology",
                    }
                ],
                "properties": [
                    {"name": "edf-privacy-audit:format", "value": fmt},
                    {"name": "edf-privacy-audit:byte_range_checked", "value": byte_range},
                    {"name": "edf-privacy-audit:audit_status", "value": status},
                    {
                        "name": "edf-privacy-audit:findings",
                        "value": ",".join(findings) if findings else "none",
                    },
                ],
            }
        )

    overall_status = "pass" if failed == 0 else "fail"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "edf-privacy-audit",
                        "version": tool_version,
                    }
                ]
            },
            "component": {
                "type": "data",
                "bom-ref": "dataset:root",
                "name": dataset_name or root.name,
            },
            "properties": [
                {"name": "edf-privacy-audit:zero_retention_mode", "value": "true"},
                {"name": "edf-privacy-audit:overall_status", "value": overall_status},
                {"name": "edf-privacy-audit:files_audited", "value": str(len(files))},
                {"name": "edf-privacy-audit:files_passed", "value": str(passed)},
                {"name": "edf-privacy-audit:files_failed", "value": str(failed)},
                {
                    "name": "edf-privacy-audit:residual_unverified_surfaces",
                    "value": ",".join(RESIDUAL_UNVERIFIED_SURFACES),
                },
            ],
        },
        "components": components,
        "declarations": {
            "claims": [
                {
                    "bom-ref": "claim:binary-header-privacy-audit",
                    "target": "dataset:root",
                    "predicate": (
                        "All audited EDF/BDF fixed headers (bytes 0-255), BrainVision .vmrk "
                        "markers, and BIDS *_scans.tsv acq_time fields were classified in RAM "
                        "under zero-retention mode."
                    ),
                    "mitigationStrategies": [
                        "Residual unverified attack surfaces explicitly declared in metadata.properties."
                    ],
                }
            ]
        },
    }


def write_databom(
    target_path: str | Path,
    output_path: str | Path,
    *,
    dataset_name: str | None = None,
    tool_version: str = "2.0.1",
) -> dict[str, Any]:
    """Generate a DataBOM with :func:`generate_databom` and write it to ``output_path`` as JSON.

    Parent directories of ``output_path`` are created if needed.

    Returns:
        The same manifest dict that was written.
    """
    bom = generate_databom(target_path, dataset_name=dataset_name, tool_version=tool_version)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    return bom
