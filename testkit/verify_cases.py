"""Pre-anonymization gate: every generated case must load in BOTH mne and edfio, and
both readers must see the planted clinical tags + TAL canaries. Exits non-zero on failure.

Usage: python -I testkit/verify_cases.py <cases-dir> <out.json>
"""
import json
import sys
import warnings
from pathlib import Path

import edfio
import mne

mne.set_log_level("WARNING")  # mne warnings are also raised via warnings.warn -> captured


HARD_TAGS = ["Sleep stage W", "Seizure"]


def tal_texts_expected(case):
    texts = [t for a in case["annotations"] for t in a["texts"]]
    return texts + case["rec0_timekeeping_extra"]


def check(cdir: Path, case: dict) -> dict:
    p = cdir / case["file"]
    bdf = p.suffix == ".bdf"
    expected = tal_texts_expected(case)
    res = {"case": case["case"], "file": case["file"], "format": case["format"]}
    for name in ("mne", "edfio"):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            try:
                if name == "mne":
                    raw = (mne.io.read_raw_bdf if bdf else mne.io.read_raw_edf)(p, preload=True)
                    seen = list(raw.annotations.description)
                    extra = {"n_times": int(raw.n_times), "ch_names": raw.ch_names}
                else:
                    e = (edfio.read_bdf if bdf else edfio.read_edf)(p)
                    seen = [a.text for a in e.annotations]
                    extra = {"num_signals": e.num_signals, "is_continuous": e.is_continuous,
                             "reserved": e.reserved}
                missing = [t for t in expected if t not in seen]
                res[name] = {"loaded": True, "annotations_seen": seen, "expected_missing": missing,
                             "warnings": [str(x.message) for x in w], **extra}
            except Exception as ex:  # noqa: BLE001 - recorded verbatim
                res[name] = {"loaded": False, "error": f"{type(ex).__name__}: {ex}",
                             "warnings": [str(x.message) for x in w]}
    # Gate: no load exception, and every canary + the two hard clinical tags are visible.
    # Any other missing text (e.g. post-gap annotations in EDF+D) or warning is recorded, not hidden.
    hard = [cn["value"] for cn in case["canaries"] if cn["group"] in ("c", "d")] + HARD_TAGS
    for n in ("mne", "edfio"):
        r = res[n]
        seen = r.get("annotations_seen", [])
        r["hard_missing"] = [h for h in hard if not any(h in s for s in seen)]
        r["gate"] = ("FAIL" if not r["loaded"] or r["hard_missing"] else
                     "PASS_WITH_WARNINGS" if r["warnings"] or r["expected_missing"] else "PASS")
    res["ok"] = all(res[n]["gate"] != "FAIL" for n in ("mne", "edfio"))
    return res


def main():
    cdir, outp = Path(sys.argv[1]), Path(sys.argv[2])
    manifest = json.loads((cdir / "manifest.json").read_text())
    results = [check(cdir, c) for c in manifest["cases"]]
    outp.write_text(json.dumps({"mne": mne.__version__, "edfio": edfio.__version__, "cases": results}, indent=2))
    for r in results:
        print(f"{r['file']:24s} ok={r['ok']}  "
              + "  ".join(f"{n}: {r[n]['gate']} missing={r[n].get('expected_missing', '-')}"
                          for n in ("mne", "edfio")))
        for n in ("mne", "edfio"):
            for wmsg in r[n]["warnings"]:
                print(f"    [{n} warning] {wmsg[:200]}")
            if not r[n]["loaded"]:
                print(f"    [{n} ERROR] {r[n]['error'][:300]}")
    sys.exit(0 if all(r["ok"] for r in results) else 1)


if __name__ == "__main__":
    main()
