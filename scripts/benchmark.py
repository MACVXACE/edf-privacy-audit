"""Measure scan / databom / scrub on large synthetic EDF+C files and write results/benchmarks.json.

The files are sparse: only the headers and each record's annotation span are written; signal samples are holes
that read back as zeros. Reading a hole costs no disk I/O, so the hash-everything runs (databom, scrub) measure
CPU and system-call cost, not disk throughput. Wall time and peak RSS are measured for each run in a fresh
process. Nothing here is estimated; every number in the output comes from a run.

Usage: python3 -I scripts/benchmark.py [--workdir DIR] [--sizes-gib 4] [--scrub-gib 1]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import resource
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
N_EEG = 64
FS = 256
ANN_SAMPLES = 60  # 120-byte annotation span per 1 s record


def fld(v, w):
    return str(v).encode().ljust(w)


def make_sparse(path: Path, target_bytes: int) -> dict:
    ns = N_EEG + 1
    rec = N_EEG * FS * 2 + ANN_SAMPLES * 2
    hb = 256 * (ns + 1)
    nrec = (target_bytes - hb) // rec
    hdr = b"0       " + fld("X X X X", 80) + fld("Startdate X X X X", 80) + b"01.01.85" + b"00.00.00"
    hdr += fld(hb, 8) + fld("EDF+C", 44) + fld(nrec, 8) + fld(1, 8) + fld(ns, 4)
    sig = [(f"EEG {i:02d}", FS) for i in range(N_EEG)] + [("EDF Annotations", ANN_SAMPLES)]
    for key, w in (("label", 16), ("t", 80), ("d", 8), ("pmin", 8), ("pmax", 8), ("dmin", 8), ("dmax", 8),
                   ("pf", 80), ("ns", 8), ("r", 32)):
        for lab, n in sig:
            hdr += fld({"label": lab, "d": "uV", "pmin": -500, "pmax": 500, "dmin": -32768, "dmax": 32767,
                        "ns": n}.get(key, "") if key != "label" else lab, w)
    assert len(hdr) == hb
    ann_off = N_EEG * FS * 2
    with path.open("wb") as f:
        f.write(hdr)
        for r in range(nrec):
            f.seek(hb + r * rec + ann_off)
            tal = f"+{r}".encode() + b"\x14\x14\x00"
            if r % 3600 == 1800:
                tal += f"+{r}.5".encode() + b"\x14Sleep stage W\x14\x00"
            f.write(tal)
        f.truncate(hb + nrec * rec)
    return {"bytes": hb + nrec * rec, "records": nrec, "signals": ns, "record_bytes": rec,
            "annotation_span_bytes": ANN_SAMPLES * 2,
            "allocated_bytes": os.stat(path).st_blocks * 512}


_WRAP = (
    "import json, resource, subprocess, sys, time\n"
    "t0 = time.perf_counter(); p = subprocess.run(sys.argv[1:], capture_output=True, text=True)\n"
    "w = time.perf_counter() - t0\n"
    "sys.stdout.write(p.stdout)\n"
    "sys.stderr.write(json.dumps({'rc': p.returncode, 'wall': w, "
    "'maxrss_kib': resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, 'err': p.stderr[-400:]}))\n"
)


def run(cmd: list[str]) -> tuple[float, float, str]:
    """Wall seconds and peak RSS (MiB) of one fresh child process, measured by a fresh wrapper process."""
    p = subprocess.run([sys.executable, "-I", "-c", _WRAP, *cmd], capture_output=True, text=True)
    meta = json.loads(p.stderr.strip().splitlines()[-1])
    if meta["rc"] not in (0, 1):
        raise SystemExit(f"{cmd} failed ({meta['rc']}): {meta['err']}")
    return meta["wall"], meta["maxrss_kib"] / 1024, p.stdout


_TRACE = (
    "import sys, tracemalloc; sys.path.insert(0, sys.argv[1]); tracemalloc.start()\n"
    "from edf_privacy_audit.scanner import scan_file\n"
    "base = tracemalloc.get_traced_memory()[1]; tracemalloc.reset_peak()\n"
    "r = scan_file(sys.argv[2]); cur, peak = tracemalloc.get_traced_memory()\n"
    "print(peak)\n"
)


def machine() -> dict:
    cpu = ""
    try:
        cpu = next(ln.split(":", 1)[1].strip() for ln in open("/proc/cpuinfo") if ln.startswith("model name"))
    except (OSError, StopIteration):
        cpu = platform.processor()
    node = shutil.which("node")
    return {
        "platform": platform.platform(),
        "cpu": cpu,
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "node": subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip() if node else None,
        "note": "cloud container used to build v2.1.0; not the author's machine",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=str(ROOT / "build" / "bench"))
    ap.add_argument("--sizes-gib", type=float, nargs="+", default=[4.0])
    ap.add_argument("--scrub-gib", type=float, default=1.0)
    a = ap.parse_args()
    wd = Path(a.workdir)
    wd.mkdir(parents=True, exist_ok=True)
    py = [sys.executable, "-I", "-c",
          "import sys; sys.path.insert(0, sys.argv.pop(1)); from edf_privacy_audit.cli import main; "
          "raise SystemExit(main())", str(ROOT / "src")]
    node_bundle = ROOT / "web" / "bench" / "dist" / "scan-node.mjs"
    runs, files = [], {}
    for gib in sorted(set(a.sizes_gib + [a.scrub_gib])):
        p = wd / f"sparse_{gib:g}GiB.edf"
        files[p.name] = make_sparse(p, int(gib * 2**30))
    for gib in sorted(set(a.sizes_gib)):
        p = wd / f"sparse_{gib:g}GiB.edf"
        info = files[p.name]
        w, rss, out = run(py + ["scan", "--json", str(p)])
        rep = json.loads(out)["reports"][0]
        traced = int(subprocess.run([sys.executable, "-I", "-c", _TRACE, str(ROOT / "src"), str(p)],
                                    capture_output=True, text=True, check=True).stdout.strip())
        runs.append({"name": "python scan", "file": p.name, "wall_s": w, "peak_rss_mib": rss,
                     "engine_peak_alloc_kib": traced / 1024,
                     "note": f"{rep['coverage']['records_scanned']} records, "
                             f"{rep['coverage']['annotation_bytes_scanned']} annotation bytes read; "
                             f"status {rep['audit_status']}; peak memory allocated by scan_file "
                             f"(tracemalloc) {traced / 1024:.0f} KiB; RSS includes the Python interpreter"})
        if node_bundle.exists():
            w, rss, out = run(["node", str(node_bundle), str(p)])
            r = json.loads(out.strip().splitlines()[-1])
            runs.append({"name": "web engine scan (Node)", "file": p.name, "wall_s": w, "peak_rss_mib": rss,
                         "note": f"header parsed in {r['header_ms']:.2f} ms; scan {r['scan_ms']:.0f} ms in-process; "
                                 f"{r['records_scanned']} records. Same TypeScript as the browser; not a browser run."})
            w, rss, out = run(["node", str(node_bundle), str(p), "hash"])
            r = json.loads(out.strip().splitlines()[-1])
            runs.append({"name": "web engine scan + file/signal SHA-256 (Node)", "file": p.name, "wall_s": w,
                         "peak_rss_mib": rss, "note": f"hash pass {r['hash_ms']:.0f} ms over {info['bytes']} bytes"})
        w, rss, out = run(py + ["databom", str(p), "-o", str(wd / "bench.cdx.json")])
        runs.append({"name": "python databom", "file": p.name, "wall_s": w, "peak_rss_mib": rss,
                     "note": "scan + SHA-256 of the whole file and of the signal bytes, one read pass"})
    p = wd / f"sparse_{a.scrub_gib:g}GiB.edf"
    vocab = wd / "vocab.txt"
    vocab.write_text("Sleep stage W\n")
    out_p = wd / "scrubbed.edf"
    if out_p.exists():
        out_p.unlink()
    w, rss, out = run(py + ["scrub", str(p), "-o", str(out_p), "--keep-vocab", str(vocab), "--json"])
    rep = json.loads(out)
    runs.append({"name": "python scrub (+6-check verify)", "file": p.name, "wall_s": w, "peak_rss_mib": rss,
                 "note": f"status {rep['status']}; checks {sum(rep['checks'].values())}/6; "
                         f"{rep['timekeeping_onsets']} onsets; writes a full-size output"})
    out_p.unlink(missing_ok=True)
    doc = {
        "measured": True,
        "measured_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "tool_version": json.loads((ROOT / "web" / "package.json").read_text())["version"],
        "machine": machine(),
        "files": files,
        "method": ("Sparse synthetic EDF+C: 64 EEG signals at 256 samples/record + 1 annotation signal, 1 s records. "
                   "Each run is a fresh process; wall time from time.perf_counter around the process; peak RSS from "
                   "getrusage(RUSAGE_CHILDREN).ru_maxrss. Holes read as zeros without disk I/O."),
        "not_measured": ["browser (no browser is available in the build environment)", "spinning-disk or network storage"],
        "runs": runs,
    }
    (ROOT / "results" / "benchmarks.json").write_text(json.dumps(doc, indent=2) + "\n")
    w, rss, _ = run([sys.executable, "-I", "-c", "pass"])
    doc["baseline_python_process"] = {"wall_s": w, "peak_rss_mib": rss}
    if shutil.which("node"):
        w, rss, _ = run(["node", "-e", "0"])
        doc["baseline_node_process"] = {"wall_s": w, "peak_rss_mib": rss}
    sha_bundle = ROOT / "web" / "bench" / "dist" / "sha-node.mjs"
    if sha_bundle.exists():
        doc["web_sha256_node"] = json.loads(subprocess.run(["node", str(sha_bundle)], capture_output=True,
                                                           text=True, check=True).stdout.strip().splitlines()[-1])
    (ROOT / "results" / "benchmarks.json").write_text(json.dumps(doc, indent=2) + "\n")
    for r in runs:
        print(f"{r['name']:46s} {r['file']:22s} {r['wall_s']:8.3f} s  "
              f"{(r['peak_rss_mib'] or 0):8.1f} MiB  {r['note']}")
    print("baselines:", doc.get("baseline_python_process"), doc.get("baseline_node_process"), doc.get("web_sha256_node"))
    for p in wd.glob("sparse_*.edf"):
        p.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
