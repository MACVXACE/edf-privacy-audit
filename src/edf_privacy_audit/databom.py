"""
CycloneDX 1.7 Clinical DataBOM Emitter (Zero-Retention), ruleset ``epa-2.1``.

Hashes audited electrophysiology files (SHA-256), classifies binary/sidecar privacy surfaces in memory with the
same rules as ``scan`` (:mod:`edf_privacy_audit.rules`), and emits a CycloneDX 1.7 JSON manifest with explicit
coverage and residual unverified surface declarations. Only finding codes, counts and hashes are written; raw
header or annotation text never is.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any, Iterable

from . import rules
from .layout import WINDOW, LayoutError, read_layout
from .scanner import scan_layout

SUPPORTED_SUFFIXES = (".edf", ".bdf", ".vmrk", ".vhdr", "_scans.tsv", "_events.tsv")

RESIDUAL_UNVERIFIED_SURFACES = [
    "raw_waveform_biometrics_reidentification",
    "edf_signal_header_free_text_label_physdim_transducer_prefiltering",
    "bids_events_tsv_free_text",
    "brainvision_vhdr_free_text",
    "tabular_quasi_identifiers_participants_tsv",
]

_PREFIX = "edf-privacy-audit:"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _hash_edf(f, L) -> tuple[str, str | None]:
    """One streaming pass: SHA-256 of the whole file and ``signal_sha256`` (non-annotation spans)."""
    fh = hashlib.sha256()
    f.seek(0)
    if not L.scannable:
        for chunk in iter(lambda: f.read(WINDOW), b""):
            fh.update(chunk)
        return fh.hexdigest(), None
    sh = hashlib.sha256()
    keep = [sp for sp in L.spans if sp.signal not in L.ann_signals]
    fh.update(f.read(L.hb))
    per = max(1, WINDOW // L.rec_size)
    r = 0
    while r < L.nrec_complete:
        n = min(per, L.nrec_complete - r)
        buf = f.read(n * L.rec_size)
        fh.update(buf)
        mv = memoryview(buf)
        for j in range(n):
            base = j * L.rec_size
            for sp in keep:
                sh.update(mv[base + sp.offset : base + sp.offset + sp.length])
        r += n
    for chunk in iter(lambda: f.read(WINDOW), b""):
        fh.update(chunk)
    return fh.hexdigest(), sh.hexdigest()


def audit_edf_bdf(path: Path, keep_vocab: Iterable[bytes] = ()) -> dict[str, Any]:
    """Classify one EDF/BDF file. Returns status, DataBOM finding codes, coverage and hashes."""
    with path.open("rb") as f:
        try:
            L = read_layout(f)
        except LayoutError:
            size = path.stat().st_size
            return {
                "status": "incomplete",
                "findings": ["truncated_header" if size < 256 else "unparseable_header"],
                "byte_range": "0-255" if size >= 256 else f"0-{max(size - 1, 0)}",
                "sha256": _sha256_file(path),
                "extra": {"records_scanned": "0", "annotation_bytes_scanned": "0"},
            }
        found, cov, allowlisted, _ = scan_layout(f, L, keep_vocab)
        file_sha, sig_sha = _hash_edf(f, L)
    codes: list[str] = []
    for fd in found:
        if fd.code == "PATIENT_ID_NOT_SCRUBBED":
            c = rules.classify_patient(L.main["patient"])
        elif fd.code == "RECORDING_ID_NOT_SCRUBBED":
            c = rules.classify_recording(L.main["recording"])
        else:
            c = rules.CODES[fd.code][1]
        if c and c not in codes:
            codes.append(c)
    incomplete = any(fd.code in rules.INTEGRITY_CODES for fd in found)
    status = "incomplete" if incomplete else ("fail" if codes else "pass")
    extra = {
        "startdate_class": rules.classify_startdate(L.main["startdate"]),
        "records_scanned": str(cov["records_scanned"]),
        "annotation_bytes_scanned": str(cov["annotation_bytes_scanned"]),
        "trailing_bytes": str(cov["trailing_bytes"]),
        "allowlisted_descriptions": str(allowlisted),
    }
    if sig_sha:
        extra["signal_sha256"] = sig_sha
    return {
        "status": status,
        "findings": codes,
        "byte_range": f"0-{256 * (L.ns + 1) - 1},annotation_spans",
        "sha256": file_sha,
        "extra": extra,
    }


def _iter_lines(path: Path):
    with path.open("rb") as f:
        yield from f


def audit_vmrk(path: Path) -> dict[str, Any]:
    """Whole-file BrainVision marker check (New Segment timestamps, Comment markers)."""
    codes: set[str] = set()
    for line in _iter_lines(path):
        codes |= rules.vmrk_line_codes(line)
    ordered = [c for c in ("vmrk_embedded_timestamp", "vmrk_comment_marker_present") if c in codes]
    return {"status": "fail" if ordered else "pass", "findings": ordered}


def audit_scans_tsv(path: Path) -> dict[str, Any]:
    """Whole-file BIDS ``*_scans.tsv`` check: ISO dates in the ``acq_time`` column."""
    idx = None
    seen_header = False
    for line in _iter_lines(path):
        line = line.rstrip(b"\r\n")
        if not line.strip():
            continue
        cols = line.split(b"\t")
        if not seen_header:
            seen_header = True
            heads = [c.strip().lower() for c in cols]
            idx = heads.index(b"acq_time") if b"acq_time" in heads else None
            if idx is None:
                break
            continue
        if idx < len(cols) and rules.ISO_DATE_RE.search(cols[idx]):
            return {"status": "fail", "findings": ["scans_tsv_iso_acq_time"]}
    return {"status": "pass", "findings": []}


def _iter_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for p in sorted(target.rglob("*")):
        if p.is_file() and p.name.lower().endswith(SUPPORTED_SUFFIXES):
            files.append(p)
    return files


def redact_name(rel: str) -> str:
    """Pseudonymous component name for a relative path (``--redact-paths``)."""
    return "sha256:" + hashlib.sha256(rel.encode("utf-8")).hexdigest()[:16]


def generate_databom(
    target_path: str | Path,
    *,
    dataset_name: str | None = None,
    tool_version: str = "2.1.0",
    keep_vocab: Iterable[bytes] = (),
    redact_paths: bool = False,
) -> dict[str, Any]:
    """Generate a zero-retention CycloneDX 1.7 DataBOM manifest for a file or BIDS directory.

    Every ``.edf``, ``.bdf``, ``.vmrk``, ``.vhdr``, ``*_scans.tsv`` and ``*_events.tsv`` file under
    ``target_path`` becomes one ``data`` component with its SHA-256 hash and a privacy classification.
    EDF/BDF files get the full ``scan`` rule set (main and signal headers, every annotation span, geometry);
    ``.vmrk`` and ``*_scans.tsv`` are read whole; ``.vhdr`` and ``*_events.tsv`` are hashed only. Raw field
    text is classified in memory and never written; only finding codes are.

    Args:
        target_path: A single file or a dataset directory (searched recursively).
        dataset_name: Name for ``metadata.component.name``; defaults to the directory name (or
            ``"redacted"`` with ``redact_paths``).
        tool_version: Version recorded in ``metadata.tools``.
        keep_vocab: Exact annotation descriptions that do not count as free text.
        redact_paths: Replace file paths and names with a SHA-256 prefix of the relative path. This is
            pseudonymisation, not secrecy: a short, guessable path can be found by hashing guesses.

    Returns:
        The manifest as a JSON-serialisable dict. ``metadata.properties`` holds
        ``edf-privacy-audit:overall_status`` (``"pass"``/``"fail"``) and per-status file counts.
    """
    root = Path(target_path).resolve()
    files = _iter_target_files(root)
    base_dir = root if root.is_dir() else root.parent
    vocab = frozenset(keep_vocab)

    components: list[dict[str, Any]] = []
    counts = {"pass": 0, "fail": 0, "incomplete": 0}

    for fp in files:
        rel = fp.relative_to(base_dir).as_posix()
        low = fp.name.lower()
        extra: dict[str, str] = {}
        if low.endswith((".edf", ".bdf")):
            res = audit_edf_bdf(fp, vocab)
            fmt, byte_range, digest, extra = "EDF/BDF", res["byte_range"], res["sha256"], res["extra"]
        else:
            if low.endswith(".vmrk"):
                res, fmt = audit_vmrk(fp), "BrainVision-VMRK"
            elif low.endswith("_scans.tsv"):
                res, fmt = audit_scans_tsv(fp), "BIDS-Scans-TSV"
            else:
                res, fmt = {"status": "pass", "findings": []}, "Electrophysiology-Sidecar"
            size = fp.stat().st_size
            byte_range = "metadata-hash-only" if fmt == "Electrophysiology-Sidecar" else (
                f"0-{size - 1}" if size else "empty")
            digest = _sha256_file(fp)
        status, findings = res["status"], res["findings"]
        counts[status] += 1
        name = redact_name(rel) if redact_paths else rel
        props = [
            {"name": _PREFIX + "format", "value": fmt},
            {"name": _PREFIX + "byte_range_checked", "value": byte_range},
            {"name": _PREFIX + "audit_status", "value": status},
            {"name": _PREFIX + "findings", "value": ",".join(findings) if findings else "none"},
        ]
        props += [{"name": _PREFIX + k, "value": v} for k, v in extra.items()]
        components.append(
            {
                "type": "data",
                "bom-ref": f"file:{name}",
                "name": name,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "data": [
                    {
                        "type": "dataset",
                        "name": name if redact_paths else fp.name,
                        "classification": "clinical-electrophysiology",
                    }
                ],
                "properties": props,
            }
        )

    failed = counts["fail"] + counts["incomplete"]
    overall_status = "pass" if failed == 0 else "fail"
    ds_name = dataset_name or ("redacted" if redact_paths else root.name)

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
                "name": ds_name,
            },
            "properties": [
                {"name": _PREFIX + "zero_retention_mode", "value": "true"},
                {"name": _PREFIX + "ruleset", "value": rules.RULESET},
                {"name": _PREFIX + "overall_status", "value": overall_status},
                {"name": _PREFIX + "files_audited", "value": str(len(files))},
                {"name": _PREFIX + "files_passed", "value": str(counts["pass"])},
                {"name": _PREFIX + "files_failed", "value": str(failed)},
                {"name": _PREFIX + "files_incomplete", "value": str(counts["incomplete"])},
                {"name": _PREFIX + "keep_vocab_entries", "value": str(len(vocab))},
                {"name": _PREFIX + "paths_redacted", "value": "true" if redact_paths else "false"},
                {
                    "name": _PREFIX + "residual_unverified_surfaces",
                    "value": ",".join(RESIDUAL_UNVERIFIED_SURFACES),
                },
            ],
        },
        "components": components,
        "declarations": {
            "evidence": [
                {
                    "bom-ref": "evidence:per-file-audit",
                    "propertyName": _PREFIX + "findings",
                    "description": (
                        "Per-component audit_status, findings and coverage properties written by "
                        f"edf-privacy-audit (ruleset {rules.RULESET}). A file whose bytes could not all be "
                        "located as EDF/BDF records is marked incomplete and counted as failed."
                    ),
                },
                {
                    "bom-ref": "evidence:residual-surfaces",
                    "propertyName": _PREFIX + "residual_unverified_surfaces",
                    "description": (
                        "Surfaces this tool does not inspect, declared so that a pass is not read as covering "
                        "them: waveform re-identification, free text in signal label/physdim/transducer/prefiltering "
                        "fields, BIDS *_events.tsv text, BrainVision .vhdr text, participants.tsv quasi-identifiers."
                    ),
                },
            ],
            "claims": [
                {
                    "bom-ref": "claim:binary-layer-privacy-audit",
                    "target": "dataset:root",
                    "predicate": (
                        "Each audited EDF/BDF file was checked with ruleset "
                        f"{rules.RULESET}: main header, signal headers, every annotation span of every data "
                        "record, and file geometry. BrainVision .vmrk and BIDS *_scans.tsv files were read whole. "
                        "Classification ran in memory; only finding codes, counts and hashes were written."
                    ),
                    "evidence": ["evidence:per-file-audit"],
                    "mitigationStrategies": ["evidence:residual-surfaces"],
                    "reasoning": (
                        "The per-file properties record what was inspected and what was found. A pass covers "
                        "only the listed surfaces; the residual surfaces are declared separately."
                    ),
                }
            ],
        },
    }


def write_databom(
    target_path: str | Path,
    output_path: str | Path,
    *,
    dataset_name: str | None = None,
    tool_version: str = "2.1.0",
    keep_vocab: Iterable[bytes] = (),
    redact_paths: bool = False,
) -> dict[str, Any]:
    """Generate a DataBOM with :func:`generate_databom` and write it to ``output_path`` as JSON.

    Parent directories of ``output_path`` are created if needed.

    Returns:
        The same manifest dict that was written.
    """
    bom = generate_databom(target_path, dataset_name=dataset_name, tool_version=tool_version,
                           keep_vocab=keep_vocab, redact_paths=redact_paths)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    return bom
