"""CLI entry point for edf-privacy-audit."""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from . import __version__
from .databom import generate_databom, write_databom
from .scanner import ScanReport, scan_file

REDACTED = "<redacted>"


def _collect_targets(paths: list[str]) -> list[Path]:
    targets: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            targets.extend(sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in {".edf", ".bdf"}))
        else:
            targets.append(p)
    return targets


def _redact(report: ScanReport) -> ScanReport:
    findings = tuple(dataclasses.replace(f, sample=REDACTED if f.sample else "") for f in report.findings)
    return dataclasses.replace(report, findings=findings)


def _format_human(reports: list[ScanReport]) -> str:
    lines: list[str] = []
    for r in reports:
        status = "CLEAN" if not r.has_findings else f"{len(r.findings)} FINDING(S)"
        kind = f"{r.format}+" if r.is_plus else r.format
        lines.append(f"[{status}] {r.path} ({kind}, {r.n_signals} signals, {r.n_records} records)")
        for f in r.findings:
            sample = f" | sample={f.sample!r}" if f.sample else ""
            lines.append(f"  - [{f.severity.upper()}] {f.location} ({f.code}): {f.message}{sample}")
    return "\n".join(lines)


def _run_scan(args: argparse.Namespace) -> int:
    targets = _collect_targets(args.paths)
    if not targets:
        print("No .edf or .bdf files found.", file=sys.stderr)
        return 2

    reports: list[ScanReport] = []
    for t in targets:
        try:
            reports.append(scan_file(t))
        except (OSError, ValueError) as exc:
            print(f"ERROR scanning {t}: {exc}", file=sys.stderr)
            return 2

    if args.redact:
        reports = [_redact(r) for r in reports]

    if args.as_json:
        payload = {
            "version": __version__,
            "files_scanned": len(reports),
            "files_with_findings": sum(1 for r in reports if r.has_findings),
            "reports": [r.to_dict() for r in reports],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(_format_human(reports))

    if args.strict and any(r.has_findings for r in reports):
        return 1
    return 0


def _run_databom(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"ERROR: path not found: {target}", file=sys.stderr)
        return 2

    if args.output:
        bom = write_databom(
            target,
            args.output,
            dataset_name=args.dataset_name,
            tool_version=__version__,
        )
        props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        print(
            f"Wrote CycloneDX 1.7 DataBOM to {args.output} "
            f"(status={props['edf-privacy-audit:overall_status']}, "
            f"audited={props['edf-privacy-audit:files_audited']}, "
            f"failed={props['edf-privacy-audit:files_failed']})"
        )
    else:
        bom = generate_databom(
            target,
            dataset_name=args.dataset_name,
            tool_version=__version__,
        )
        print(json.dumps(bom, indent=2))

    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    if args.strict and props["edf-privacy-audit:overall_status"] != "pass":
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="edf-privacy-audit",
        description="Zero-dependency privacy linter and CycloneDX 1.7 DataBOM emitter for electrophysiology files.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan one or more EDF/BDF files or directories for potential PHI leaks.")
    scan_p.add_argument("paths", nargs="+", help="Path(s) to .edf/.bdf files or directories.")
    scan_p.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output.")
    scan_p.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any privacy finding is detected (for CI pipelines).",
    )
    scan_p.add_argument(
        "--redact",
        action="store_true",
        help="Replace each finding's raw header/annotation sample with <redacted> (keeps PHI out of CI logs).",
    )

    bom_p = sub.add_parser(
        "databom",
        help="Emit a zero-retention CycloneDX 1.7 DataBOM manifest for a file or BIDS directory.",
    )
    bom_p.add_argument("path", help="Path to an electrophysiology file or BIDS dataset directory.")
    bom_p.add_argument("-o", "--output", help="Write DataBOM JSON to this file (prints to stdout if omitted).")
    bom_p.add_argument("--dataset-name", help="Optional dataset name override for metadata.component.name.")
    bom_p.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any audited file fails privacy checks (for CI gates).",
    )

    args = parser.parse_args(argv)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "databom":
        return _run_databom(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
