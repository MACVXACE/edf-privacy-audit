"""CLI entry point for edf-privacy-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import ScanReport, scan_file


def _collect_targets(paths: list[str]) -> list[Path]:
    targets: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            targets.extend(sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in {".edf", ".bdf"}))
        else:
            targets.append(p)
    return targets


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="edf-privacy-audit",
        description="Zero-dependency privacy linter for EDF, EDF+, and BDF neurophysiology files.",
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

    args = parser.parse_args(argv)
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


if __name__ == "__main__":
    raise SystemExit(main())
