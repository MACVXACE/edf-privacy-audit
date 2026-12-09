"""Independent consistency check: every count in LEAK_AUDIT_REPORT.md and README.md must match
audit_results.json, and (if build outputs still exist) a plain byte re-scan of the outputs.

Usage: python -I audit/verify_report.py <results-dir> <readme>
Exits non-zero on the first class of mismatch, printing every mismatch found.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTROL = "INPUT_CONTROL (no anonymizer)"


def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def main():
    results, readme = Path(sys.argv[1]), Path(sys.argv[2])
    res = json.loads((results / "audit_results.json").read_text())
    rows = res["rows"]
    report = (results / "LEAK_AUDIT_REPORT.md").read_text()
    readme_t = readme.read_text()
    errs, checked = [], 0
    by_key = {(r["tool"], r["case"]): r for r in rows}

    # 1) Recount from raw per-canary hit records (not from n_leaked fields).
    def leaked(r):
        return sum(bool(c["hits"]) for c in r["canaries"])

    for r in rows:
        if r["status"] != "RAN":
            continue
        if leaked(r) != r["n_leaked"] or len(r["canaries"]) != r["n_canaries"]:
            errs.append(f"json self-inconsistent: {r['tool']} {r['case']}")
        # 2) Independent byte re-scan of outputs, when they still exist.
        files = [ROOT / f for f in r["output_files"]]
        if all(f.exists() for f in files):
            blobs = [f.read_bytes().lower() for f in files]
            n = sum(any(b.count(c["value"].lower().encode()) for b in blobs) for c in r["canaries"])
            checked += 1
            if n != r["n_leaked"]:
                errs.append(f"byte re-scan mismatch {r['tool']} {r['case']}: rescan={n} json={r['n_leaked']}")

    # 2b) Side locations (clean_eeg raw dump, temp dir, files left outside quarantine/): byte recount.
    case_canaries = {c["case"]: c["canaries"] for c in res["manifest"]["cases"]}
    for r in rows:
        for key, sub in r.get("aux", {}).items():
            if not isinstance(sub, dict) or "canaries_found" not in sub:
                continue
            d = ROOT / sub["dir"]
            if not d.is_dir():
                continue
            fs = [f for f in d.rglob("*") if f.is_file() and f.name in sub["files"]
                  and "quarantine" not in f.relative_to(d).parts]
            blobs = [f.read_bytes().lower() for f in fs]
            n = sum(any(c["value"].lower().encode() in b for b in blobs) for c in case_canaries[r["case"]])
            checked += 1
            if n != len(sub["canaries_found"]):
                errs.append(f"aux re-scan mismatch {r['tool']} {r['case']} {key}: rescan={n} json={len(sub['canaries_found'])}")

    # 3) Verified leak table rows in the report.
    yn = lambda v: "yes" if v else "no"  # noqa: E731

    def tag(r, name):  # same rule as check_leaks.tag_status, re-derived from the JSON fields
        if r["clinical_tags_in_primary"][name]["present"]:
            return "yes"
        return "sidecar" if any(n.lower().endswith((".edf", ".bdf")) for n in r["clinical_tags_in_sidecars"][name]) else "no"
    n_table = 0
    for line in report.splitlines():
        c = cells(line)
        if len(c) == 11 and (c[0], c[1]) in by_key:
            r = by_key[(c[0], c[1])]
            n_table += 1
            if r["status"] != "RAN":
                if c[3] != r["status"]:
                    errs.append(f"status cell {c[:2]}")
                continue
            exp = [f"{leaked(r)}/{len(r['canaries'])}", tag(r, "Sleep stage W"), tag(r, "Seizure"), tag(r, "Photic 10Hz"),
                   yn(r["signal_sha256_in"] is not None and r["signal_sha256_in"] == r["signal_sha256_out"]),
                   f"{r['output_loads']['mne']['status']} / {r['output_loads']['edfio']['status']}"]
            got = [c[4], c[6], c[7], c[8], c[9], c[10]]
            if exp != got:
                errs.append(f"report row {c[0]} {c[1]}: expected {exp} got {got}")
    if n_table != len(rows):
        errs.append(f"report verified table has {n_table} rows, json has {len(rows)}")

    # 4) tool x case matrices (report + README) and pooled group matrix.
    for name, text in (("report", report), ("README", readme_t)):
        n = 0
        hdr = None
        for line in text.splitlines():
            c = cells(line)
            if c and c[0] == "Tool (default settings)":
                hdr = [h.split()[0] for h in c[1:]]
                continue
            if hdr and len(c) == len(hdr) + 1 and any((c[0], k) in by_key for k in hdr):
                for k, v in zip(hdr, c[1:]):
                    r = by_key[(c[0], k)]
                    e = r["status"] if r["status"] != "RAN" else f"{leaked(r)}/{len(r['canaries'])}"
                    n += 1
                    if v != e:
                        errs.append(f"{name} matrix {c[0]} {k}: expected {e} got {v}")
            elif hdr and not line.startswith("|"):
                hdr = None
        if n != len(rows):
            errs.append(f"{name} matrix has {n} cells, json has {len(rows)} rows")
    for line in report.splitlines():
        c = cells(line)
        if len(c) == 5 and any(x.endswith("leaked") for x in c[1:]):
            for g, v in zip("abcd", c[1:]):
                cs = [x for r in rows if r["tool"] == c[0] and r["status"] == "RAN" for x in r["canaries"] if x["group"] == g]
                e = f"{sum(bool(x['hits']) for x in cs)}/{len(cs)} leaked" if cs else "—"
                if v not in (e, "NOT_EXECUTED_LOCALLY"):
                    errs.append(f"group matrix {c[0]} {g}: expected {e} got {v}")

    # 5) Headline denominators, recomputed here.
    ex = [r for r in rows if r["status"] == "RAN" and r["tool"] != CONTROL]
    runs = [r for r in ex if any(x["group"] in "cd" for x in r["canaries"])]
    lr = sum(any(x["group"] in "cd" and x["hits"] for x in r["canaries"]) for r in runs)
    head = f"**{lr}/{len(runs)}** executed runs"
    for name, text in (("report", report), ("README", readme_t)):
        if head not in text:
            errs.append(f"{name}: headline '{head}' not found")
        for m in re.finditer(r"\*\*(\d+)/(\d+)\*\* executed runs", text):
            if m.group(0) != head:
                errs.append(f"{name}: stale headline {m.group(0)}")

    # 5b) mne-bids events.tsv finding, recomputed here.
    bids = [r for r in ex if r["tool"].startswith("mne-bids") and any(x["group"] in "cd" for x in r["canaries"])]
    tsv = [r for r in bids if any(h["file"].endswith("events.tsv") for x in r["canaries"] for h in x["hits"])]
    frag = f"In {len(tsv)}/{len(bids)} mne-bids runs on files with TAL/Record-0 canaries"
    for name, text in (("report", report), ("README", readme_t)):
        if frag not in text:
            errs.append(f"{name}: mne-bids finding '{frag}' not found")

    # 6) README must carry the generated block (its cells are checked in step 4).
    if "<!-- BEGIN GENERATED" not in readme_t:
        errs.append("README has no generated block")

    print(f"verify_report: rows={len(rows)} report_table_rows={n_table} byte_rescanned_runs={checked} "
          f"headline={head!r} mismatches={len(errs)}")
    for e in errs:
        print("  MISMATCH:", e)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
