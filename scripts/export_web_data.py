"""Export the web workbench's bundled data from the repository's own result files. Stdlib only.

Writes web/src/data/{auditMatrix,censusSummary,upstream,fixtures,provenance}.json. Every number the site shows is
derived from these files at build time; nothing is fetched at run time (the page's CSP has connect-src 'none').

* auditMatrix.json   <- results/audit_results.json (per-run leak counts; canary VALUES are not exported)
* censusSummary.json <- results/openneuro_census_summary.json (aggregate only, copied unchanged)
* upstream.json      <- the "Upstream activity" table in README.md
* fixtures.json      <- five synthetic demo files (base64) built with testkit/gen_audit_cases.py helpers
* benchmarks.json    <- results/benchmarks.json (measured; absent until scripts/benchmark.py runs)
* provenance.json    <- SHA-256 of every source file above

Usage: python3 -I scripts/export_web_data.py
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "web" / "src" / "data"
sys.path.insert(0, str(ROOT / "testkit"))
sys.path.insert(0, str(ROOT / "src"))

import gen_audit_cases as gac  # noqa: E402
import gen_parity_corpus as gpc  # noqa: E402


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def matrix() -> dict:
    src = ROOT / "results" / "audit_results.json"
    d = json.loads(src.read_text())
    rows = []
    for r in d["rows"]:
        row = {k: r.get(k) for k in ("tool", "case", "file", "format", "status")}
        if r["status"] == "RAN":
            groups: dict[str, list[int]] = {}
            for c in r["canaries"]:
                g = groups.setdefault(c["group"], [0, 0])
                g[1] += 1
                g[0] += bool(c["hits"])
            row.update(
                n_leaked=sum(bool(c["hits"]) for c in r["canaries"]),
                n_canaries=len(r["canaries"]),
                groups={k: {"leaked": v[0], "total": v[1]} for k, v in sorted(groups.items())},
                leak_regions=r["leak_regions"],
                signal_sha256_match=r["signal_sha256_match"],
                output_layout_consistent=r["output_layout_consistent"],
                tags={t: ("yes" if r["clinical_tags_in_primary"][t]["present"] else
                          "sidecar" if any(n.lower().endswith((".edf", ".bdf"))
                                           for n in r["clinical_tags_in_sidecars"][t]) else "no")
                      for t in ("Sleep stage W", "Seizure", "Photic 10Hz")},
                loads={k: v["status"] for k, v in r["output_loads"].items()},
                header_after_version=(r.get("header_after") or {}).get("version"),
                header_after_reserved=(r.get("header_after") or {}).get("reserved"),
                output_files=sorted(Path(f).name for f in r["output_files"]),
                events_tsv_canaries=sum(any(h["file"].endswith("events.tsv") for h in c["hits"])
                                        for c in r["canaries"]),
            )
        else:
            reason = (r.get("reason") or r.get("error") or "")[:300]
            row.update(reason=re.sub(r"ZQ[A-Z2-7]{2,10}", "<canary>", reason))
        rows.append(row)
    cases = [{"case": c["case"], "file": c["file"], "format": c["format"], "groups": c["groups"],
              "n_canaries": len(c["canaries"])} for c in d["manifest"]["cases"]]
    prov = d["provenance"]
    return {
        "source": "results/audit_results.json",
        "generated_utc": prov.get("generated_utc"),
        "packages": prov.get("packages"),
        "cases": cases,
        "rows": rows,
    }


def upstream() -> dict:
    text = (ROOT / "README.md").read_text()
    m = re.search(r"## Upstream activity\n\n(.*?)\n\n(\|.*?)\n\n", text, re.S)
    if not m:
        raise SystemExit("README.md: Upstream activity table not found")
    asof = re.search(r"as of (\d{4}-\d{2}-\d{2})", m.group(1))
    rows = []
    for line in m.group(2).splitlines()[2:]:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        links = re.findall(r"\[([^\]]+)\]\((https://github\.com/[^)]+)\)", line)
        rows.append({"repository": cells[0].strip("`"), "item": cells[1], "type": cells[2], "summary": cells[3],
                     "status": cells[4], "links": [{"text": t, "url": u} for t, u in links]})
    return {"source": "README.md#upstream-activity", "as_of": asof.group(1) if asof else None, "rows": rows}


def fixtures() -> dict:
    """Five synthetic demo files. Planted strings are 'ZQ' + 10 base32 chars, never real data."""
    out = []

    def add(name, label, b, vocab):
        out.append({"name": name, "label": label, "vocab": vocab, "size": len(b),
                    "sha256": hashlib.sha256(b).hexdigest(), "b64": base64.b64encode(b).decode()})

    demo_vocab = gac.CLINICAL_TAGS
    add("demo_clean_edfC.edf", "Clean BIDS-style EDF+C", gpc.make(), [])
    # Leaky hospital EDF+C: header, signal-header, TAL and Record-0 canaries in one EDF+C file.
    cont = [float(i) for i in range(gac.N_RECORDS)]
    cid = "demo"

    def c(field):
        return gac.canary(cid, field)

    anns = [(1, 5, ["Sleep stage W"]), (2, None, [f"Tech note: patient {c('tal.freetext')} reports headache"]),
            (3.5, 2, ["Seizure", f"Witness {c('tal.with_seizure')} at bedside"]), (6, 3, ["Photic 10Hz"])]
    raw, _ = gac.build(
        cid, "EDF", "C",
        f"{c('patient.code')} F 02-MAY-1951 {c('patient.name')} {c('patient.additional')}",
        f"Startdate 02-MAR-2002 {c('recording.admincode')} {c('recording.technician')} Telemetry03",
        {0: {"transducer": c("sig0.transducer"), "reserved": c("sig0.reserved")},
         1: {"prefilter": c("sig1.prefiltering")}},
        [f"Start {c('rec0_tk.extra1')}"], anns, cont)
    add("demo_leaky_hospital_edfC.edf", "Leaky hospital EDF+C (header + signal header + TAL)", raw, demo_vocab)
    named = gpc.named_cases(Path("."))
    add("demo_discontinuous_edfD_gap.edf", "Discontinuous EDF+D with a 5 s gap", named["P4_c4_edfD_gap.edf"], demo_vocab)
    add("demo_24bit_bdfC.bdf", "24-bit BDF+C (0xFF BIOSEMI)", named["P6_c6_bdfC_all.bdf"], demo_vocab)
    add("demo_markers.vmrk", "BrainVision .vmrk markers", named["P10_markers.vmrk"], [])
    return {"generator": "scripts/export_web_data.py", "fixtures": out}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    files = {
        "auditMatrix.json": matrix(),
        "censusSummary.json": json.loads((ROOT / "results" / "openneuro_census_summary.json").read_text()),
        "upstream.json": upstream(),
        "fixtures.json": fixtures(),
        "benchmarks.json": (json.loads((ROOT / "results" / "benchmarks.json").read_text())
                            if (ROOT / "results" / "benchmarks.json").exists() else {"measured": False}),
    }
    for name, obj in files.items():
        (OUT / name).write_text(json.dumps(obj, indent=1, sort_keys=False) + "\n")
    prov = {
        "sources": {p: sha(ROOT / p) for p in ("results/audit_results.json", "results/openneuro_census_summary.json",
                                               "README.md", "testkit/gen_audit_cases.py",
                                               "testkit/gen_parity_corpus.py")}
        | ({"results/benchmarks.json": sha(ROOT / "results/benchmarks.json")}
           if (ROOT / "results/benchmarks.json").exists() else {}),
        "outputs": {n: sha(OUT / n) for n in files},
    }
    (OUT / "provenance.json").write_text(json.dumps(prov, indent=1) + "\n")
    for n in files:
        print(f"wrote web/src/data/{n} ({(OUT / n).stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
