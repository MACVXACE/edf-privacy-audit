"""Run every locally runnable anonymizer, with its default settings, on every generated case.

Usage: python -I audit/run_audit.py <cases-dir> <work-dir>
Writes <work-dir>/run_record.json (consumed by audit/check_leaks.py).
"""
import importlib.util
import json
import shutil
import subprocess
import sys
import traceback
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
C_BIN = ROOT / "build" / "edf-anonymize"
PRERAU_PY = ROOT / "ext/prerau_git/EDF_deidentify_toolbox/Functions/python/EDFdeidentify_function.py"
TOOLS_PY = ROOT / ".venv-tools/bin/python"  # second venv: pyedflib, clean_eeg (testkit/requirements-tools.txt)
CLEAN_EEG_SRC = ROOT / "ext/clean_eeg/src"
CLEAN_EEG_SUBJECT = "R1001N"  # must match clean_eeg's ^R1\d{3}[ACDEFHJMNPST]$; site N has no per-site rules
FREE_TEXT_NAME = ("Jordan", "Doe")  # a subject name that appears nowhere in the inputs


class ToolFailed(RuntimeError):
    """A run that produced no usable output, with a status and paths still worth scanning."""
    def __init__(self, msg, status="ERROR", extra=None):
        super().__init__(msg)
        self.status, self.extra = status, extra or {}


def tool_physionet(src: Path, out: Path):
    dst = out / src.name
    p = subprocess.run([str(C_BIN), str(src), str(dst)], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"exit {p.returncode}: {p.stderr}")
    return dst, p.stderr


def tool_prerau_py(src: Path, out: Path):
    spec = importlib.util.spec_from_file_location("prerau_edf_deidentify", PRERAU_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.edf_deidentify(str(src), save_dir=str(out))  # defaults: copy, not overwrite
    # function names output basename[0:-4] + '_deidentified.edf' (source line 39)
    return out / (src.name[:-4] + "_deidentified.edf"), ""


def tool_edfio(src: Path, out: Path):
    import edfio
    e = (edfio.read_bdf if src.suffix == ".bdf" else edfio.read_edf)(src)
    e.anonymize()
    dst = out / src.name
    e.write(dst)
    return dst, ""


def tool_mne(src: Path, out: Path):
    import mne
    bdf = src.suffix == ".bdf"
    raw = (mne.io.read_raw_bdf if bdf else mne.io.read_raw_edf)(src, preload=True)
    raw.anonymize()
    dst = out / src.name
    mne.export.export_raw(dst, raw, fmt="bdf" if bdf else "edf", overwrite=True)
    return dst, ""


def tool_mne_bids(src: Path, out: Path):
    import mne
    import mne_bids
    bdf = src.suffix == ".bdf"
    raw = (mne.io.read_raw_bdf if bdf else mne.io.read_raw_edf)(src, preload=False)
    daysback_min, _ = mne_bids.get_anonymization_daysback(raw)
    bp = mne_bids.BIDSPath(subject="01", task="audit", datatype="eeg", root=out / "bids")
    bp = mne_bids.write_raw_bids(raw, bp, anonymize=dict(daysback=daysback_min), overwrite=True)
    return Path(bp.fpath), f"daysback={daysback_min}"


def tool_pyedflib(src: Path, out: Path):
    dst = out / src.name
    code = "import sys, pyedflib.highlevel as h; h.anonymize_edf(sys.argv[1], new_file=sys.argv[2])"
    p = subprocess.run([str(TOOLS_PY), "-I", "-c", code, str(src), str(dst)], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"exit {p.returncode}: {_last_exception_line(p.stderr)}")
    return dst, ""


def _last_exception_line(text: str) -> str:
    """Final 'SomeError: message' line of a traceback (falls back to the last non-empty line)."""
    lines = [s.strip() for s in text.splitlines() if s.strip()]
    hits = [s for s in lines if s.split(":", 1)[0].endswith(("Error", "Exception"))]
    return (hits or lines or [""])[-1][:300]


def _clean_eeg(src: Path, out: Path, first: str, middles: list, last: str):
    """clean_eeg's CLI in its default in-place mode, run headless.

    The input is copied into its own directory (`out`), which clean_eeg modifies in place. clean_eeg also
    writes a raw, pre-redaction annotation dump to the sibling directory `<out>_original_annotations`; its
    transfer step excludes that directory by design, so it is kept outside `out` and scanned separately.
    Flags beyond names are the headless switches clean_eeg documents: approve the in-place prompt, skip the
    end-of-run review/transfer prompt, and skip the header-name consistency prompt (redaction still runs on
    every header field).
    """
    src, out = src.resolve(), out.resolve()
    shutil.copy2(src, out / src.name)
    tmp = out.parent / f"{out.name}_tmp"
    tmp.mkdir()
    argv = [str(TOOLS_PY), "-s", "-m", "clean_eeg.clean_subject_eeg", "--input_path", str(out),
            "--subject_code", CLEAN_EEG_SUBJECT, "--first_name", first, "--last_name", last,
            *(["--middle_name", "_".join(middles)] if middles else ["--no_middle_name"]),
            "--skip_header_name_check", "--approve-confirmations", "in-place", "--no-launch-review"]
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(CLEAN_EEG_SRC), "TMPDIR": str(tmp), "HOME": str(tmp)}
    p = subprocess.run(argv, capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, cwd=tmp)
    (out.parent / f"{out.name}_console.txt").write_text(p.stdout + "\n--- stderr ---\n" + p.stderr)
    cleaned = sorted(f for f in out.glob(f"*_{CLEAN_EEG_SUBJECT}_*.edf") if not f.name.endswith("_annotations.edf"))
    extra = {"raw_annotation_dump_dir": str(out.parent / f"{out.name}_original_annotations"),
             "tmp_dir": str(tmp), "input_copy": str(out / src.name)}
    if p.returncode == 0 and len(cleaned) == 1:
        return cleaned[0], f"subject_code={CLEAN_EEG_SUBJECT}", extra
    # clean_eeg prints the per-file reason on stdout ("ERROR: Failed to ..." followed by the message line).
    lines = [s.strip() for s in p.stdout.splitlines()]
    why = next((lines[i + 2] for i, s in enumerate(lines[:-2]) if s.startswith("ERROR: Failed to")), "")
    quarantined = sorted(str(f.relative_to(ROOT)) for f in (out / "quarantine").glob("*")) if (out / "quarantine").is_dir() else []
    status = "QUARANTINED" if p.returncode == 0 and quarantined else "ERROR"
    raise ToolFailed(f"exit {p.returncode}; {why or _last_exception_line(p.stderr)}", status,
                     dict(extra, quarantined=quarantined))


def tool_clean_eeg_name_contract(src: Path, out: Path):
    """Intended contract: the operator declares the subject's name. Every planted canary in the case is
    declared as a name part (first, middle names, last)."""
    import json
    case = next(c for c in json.loads((src.parent / "manifest.json").read_text())["cases"] if c["file"] == src.name)
    vals = [c["value"] for c in case["canaries"]]
    return _clean_eeg(src, out, vals[0], vals[1:-1], vals[-1])


def tool_clean_eeg_free_text(src: Path, out: Path):
    """Canaries are arbitrary free text; the declared subject name appears nowhere in the file."""
    return _clean_eeg(src, out, FREE_TEXT_NAME[0], [], FREE_TEXT_NAME[1])


TOOLS = {
    "physionet_edf-anonymize": tool_physionet,
    "prerau_EDFdeidentify_py": tool_prerau_py,
    "edfio_anonymize": tool_edfio,
    "mne_anonymize_export": tool_mne,
    "mne-bids_write_raw_bids": tool_mne_bids,
    "pyedflib_anonymize_edf": tool_pyedflib,
    "clean_eeg_name_contract": tool_clean_eeg_name_contract,
    "clean_eeg_free_text": tool_clean_eeg_free_text,
}
NOT_RUNNABLE = {
    "prerau_EDF_deidentify_m": "MATLAB source; no `matlab` or `octave` binary found on this machine",
}


def main():
    import mne
    mne.set_log_level("WARNING")
    cases_dir, work = Path(sys.argv[1]), Path(sys.argv[2])
    if work.exists():
        shutil.rmtree(work)
    manifest = json.loads((cases_dir / "manifest.json").read_text())
    runs = []
    for tool, fn in TOOLS.items():
        for case in manifest["cases"]:
            src = cases_dir / case["file"]
            out = work / tool / case["case"]
            out.mkdir(parents=True)
            rec = {"tool": tool, "case": case["case"], "input": str(src), "out_dir": str(out)}
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter("always")
                try:
                    res = fn(src, out)
                    rec.update(status="RAN", primary_output=str(res[0]), note=res[1].strip())
                    rec.update(res[2] if len(res) > 2 else {})
                except ToolFailed as ex:
                    rec.update(status=ex.status, error=str(ex).replace(str(ROOT) + "/", ""), **ex.extra)
                except Exception as ex:  # noqa: BLE001 - recorded verbatim
                    rec.update(status="ERROR", error=f"{type(ex).__name__}: {ex}".replace(str(ROOT) + "/", ""),
                               traceback=traceback.format_exc(limit=3))
            rec["warnings"] = sorted({str(x.message) for x in w})
            runs.append(rec)
            print(f"{tool:26s} {case['case']}  {rec['status']}  {rec.get('error', '')[:150]}")
    for tool, why in NOT_RUNNABLE.items():
        for case in manifest["cases"]:
            runs.append({"tool": tool, "case": case["case"], "status": "NOT_EXECUTED_LOCALLY", "reason": why})
    (work / "run_record.json").write_text(json.dumps(runs, indent=2))


if __name__ == "__main__":
    main()
