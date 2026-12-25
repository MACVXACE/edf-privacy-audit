"""CLI entry point for edf-privacy-audit."""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from . import __version__
from .databom import generate_databom, write_databom
from .layout import LayoutError
from .scanner import ScanReport, load_vocab, scan_file
from .scrub import scrub_file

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
        if r.incomplete:
            status += ", INCOMPLETE"
        kind = f"{r.format}+" if r.is_plus else r.format
        cov = r.coverage
        lines.append(
            f"[{status}] {r.path} ({kind}, {r.n_signals} signals, {r.n_records} records; "
            f"{cov.get('annotation_bytes_scanned', 0)} annotation bytes scanned"
            + (f", {cov['trailing_bytes']} trailing bytes" if cov.get("trailing_bytes") else "")
            + (f", {r.allowlisted} allowlisted" if r.allowlisted else "")
            + ")"
        )
        for f in r.findings:
            sample = f" | sample={f.sample!r}" if f.sample else ""
            lines.append(f"  - [{f.severity.upper()}] {f.location} ({f.code}): {f.message}{sample}")
    return "\n".join(lines)


def _vocab(args: argparse.Namespace) -> frozenset[bytes]:
    return load_vocab(args.keep_vocab) if getattr(args, "keep_vocab", None) else frozenset()


def _run_scan(args: argparse.Namespace) -> int:
    targets = _collect_targets(args.paths)
    if not targets:
        print("No .edf or .bdf files found.", file=sys.stderr)
        return 2
    try:
        vocab = _vocab(args)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"ERROR reading --keep-vocab: {exc}", file=sys.stderr)
        return 2

    reports: list[ScanReport] = []
    for t in targets:
        try:
            reports.append(scan_file(t, keep_vocab=vocab))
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
            "files_incomplete": sum(1 for r in reports if r.incomplete),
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
    try:
        vocab = _vocab(args)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"ERROR reading --keep-vocab: {exc}", file=sys.stderr)
        return 2
    kw = dict(dataset_name=args.dataset_name, tool_version=__version__, keep_vocab=vocab,
              redact_paths=args.redact_paths)

    if args.output:
        bom = write_databom(target, args.output, **kw)
        props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        print(
            f"Wrote CycloneDX 1.7 DataBOM to {args.output} "
            f"(status={props['edf-privacy-audit:overall_status']}, "
            f"audited={props['edf-privacy-audit:files_audited']}, "
            f"failed={props['edf-privacy-audit:files_failed']}, "
            f"incomplete={props['edf-privacy-audit:files_incomplete']})"
        )
    else:
        bom = generate_databom(target, **kw)
        print(json.dumps(bom, indent=2))

    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    if args.strict and props["edf-privacy-audit:overall_status"] != "pass":
        return 1
    return 0


def _run_scrub(args: argparse.Namespace) -> int:
    try:
        vocab = _vocab(args)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"ERROR reading --keep-vocab: {exc}", file=sys.stderr)
        return 2
    try:
        rep = scrub_file(args.src, args.output, keep_vocab=vocab, keep_time=args.keep_time, overwrite=args.overwrite)
    except (OSError, ValueError, LayoutError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(rep.to_dict(), indent=2))
    elif rep.status == "scrubbed":
        kept = sum(rep.kept.values())
        print(f"[SCRUBBED] {rep.src} -> {rep.dst}")
        print(f"  verified 6/6: {', '.join(k for k, v in rep.checks.items() if v)}")
        print(f"  signal_sha256 in = out = {rep.signal_sha256_out}")
        print(f"  timekeeping onsets preserved: {rep.timekeeping_onsets}; descriptions removed: "
              f"{rep.removed_descriptions}; allowlisted descriptions kept: {kept}")
        print(f"  re-scan: 0 findings outside the allowlist ({len(vocab)} vocab entr{'y' if len(vocab) == 1 else 'ies'})")
        print(f"  output sha256: {rep.output_sha256}")
    else:
        print(f"[REFUSED] {rep.src}: {rep.reason}", file=sys.stderr)
    if rep.status == "scrubbed" and args.databom:
        write_databom(rep.dst, args.databom, tool_version=__version__, keep_vocab=vocab, redact_paths=True)
        print(f"  DataBOM: {args.databom}")
    return 0 if rep.status == "scrubbed" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="edf-privacy-audit",
        description="Zero-dependency privacy linter, spec-preserving scrubber and CycloneDX 1.7 DataBOM emitter "
        "for electrophysiology files.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    vocab_help = ("File of exact UTF-8 annotation descriptions to keep, one per line (no trimming or case folding). "
                  "Matching descriptions are not counted as free text. Empty by default.")

    scan_p = sub.add_parser("scan", help="Scan one or more EDF/BDF files or directories for potential PHI leaks.")
    scan_p.add_argument("paths", nargs="+", help="Path(s) to .edf/.bdf files or directories.")
    scan_p.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output.")
    scan_p.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any privacy or integrity finding is detected (for CI pipelines).",
    )
    scan_p.add_argument(
        "--redact",
        action="store_true",
        help="Replace each finding's raw header/annotation sample with <redacted> (keeps PHI out of CI logs).",
    )
    scan_p.add_argument("--keep-vocab", metavar="FILE", help=vocab_help)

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
        help="Exit with code 1 if any audited file fails privacy checks or is incomplete (for CI gates).",
    )
    bom_p.add_argument("--keep-vocab", metavar="FILE", help=vocab_help)
    bom_p.add_argument(
        "--redact-paths",
        action="store_true",
        help="Replace file paths and names in the manifest with a SHA-256 prefix of the relative path.",
    )

    scrub_p = sub.add_parser(
        "scrub",
        help="Write a scrubbed copy of one EDF/BDF file; refuses unless all six verifier checks pass.",
    )
    scrub_p.add_argument("src", help="Input .edf/.bdf file (never modified).")
    scrub_p.add_argument("-o", "--output", required=True, help="Output file (must not exist unless --overwrite).")
    scrub_p.add_argument("--keep-vocab", metavar="FILE", help=vocab_help)
    scrub_p.add_argument("--keep-time", action="store_true",
                         help="Keep the header starttime (default: set to 00.00.00).")
    scrub_p.add_argument("--overwrite", action="store_true", help="Replace an existing output file.")
    scrub_p.add_argument("--json", action="store_true", dest="as_json", help="Print the scrub report as JSON.")
    scrub_p.add_argument("--databom", metavar="FILE",
                         help="Also write a CycloneDX 1.7 DataBOM (paths redacted) for the scrubbed output.")

    args = parser.parse_args(argv)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "databom":
        return _run_databom(args)
    if args.command == "scrub":
        return _run_scrub(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
