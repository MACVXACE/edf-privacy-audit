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


TOOLS = {
    "physionet_edf-anonymize": tool_physionet,
    "prerau_EDFdeidentify_py": tool_prerau_py,
    "edfio_anonymize": tool_edfio,
    "mne_anonymize_export": tool_mne,
    "mne-bids_write_raw_bids": tool_mne_bids,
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
                    primary, note = fn(src, out)
                    rec.update(status="RAN", primary_output=str(primary), note=note.strip())
                except Exception as ex:  # noqa: BLE001 - recorded verbatim
                    rec.update(status="ERROR", error=f"{type(ex).__name__}: {ex}",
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
