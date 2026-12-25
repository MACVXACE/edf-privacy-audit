"""Independent verification of `edf-privacy-audit scrub` on the six audit cases (c1-c6).

Scrubs every case with the demo keep-vocabulary (the three clinical tags), then checks each output with code
that does NOT come from the scrubber:

* the canary byte search and signal hash of audit/check_leaks.py (ascii, utf-8, latin-1; plus utf-16-le/be here);
* edfio and mne as third-party readers: the file loads, and each clinical tag is at its original onset;
* file size, version field and every byte outside the header and the annotation spans unchanged.

Usage: python -I audit/check_scrub.py <cases-dir> <out-dir> <results-json>
Exits non-zero if any check fails.
"""
import json
import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "audit"))

import check_leaks as cl  # noqa: E402  (canary search, layout, signal hash, loaders)
import edfio  # noqa: E402
import mne  # noqa: E402

from edf_privacy_audit import __version__  # noqa: E402
from edf_privacy_audit.cli import main as cli_main  # noqa: E402

mne.set_log_level("ERROR")
TAGS = ["Sleep stage W", "Seizure", "Photic 10Hz"]


def utf16_hits(data: bytes, value: str) -> int:
    return sum(data.count(value.encode(enc)) for enc in ("utf-16-le", "utf-16-be"))


def ann_bytes_mask(b: bytes, L) -> bytearray:
    """1 for header bytes and annotation-signal bytes, 0 for signal samples."""
    m = bytearray(len(b))
    m[: L["hb"]] = b"\x01" * L["hb"]
    for r in range(L["nrec"]):
        base, a = L["hb"] + r * L["rec_size"], 0
        for lab, n in zip(L["labels"], L["nsamp"]):
            if lab in cl.ANN_LABELS:
                m[base + a : base + a + n * L["bps"]] = b"\x01" * (n * L["bps"])
            a += n * L["bps"]
    return m


def tag_onsets_edfio(p: Path):
    e = (edfio.read_bdf if p.suffix == ".bdf" else edfio.read_edf)(p)
    return sorted((round(a.onset, 6), a.text) for a in e.annotations if a.text in TAGS)


def main():
    cases, out, res_path = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((cases / "manifest.json").read_text())
    vocab = out / "demo_keep_vocab.txt"
    vocab.write_text("\n".join(manifest["clinical_tags"]) + "\n", encoding="utf-8")
    rows, errs = [], []
    total_canaries = 0
    for c in manifest["cases"]:
        src, dst = cases / c["file"], out / c["file"]
        if dst.exists():
            dst.unlink()
        rc = cli_main(["scrub", str(src), "-o", str(dst), "--keep-vocab", str(vocab)])
        row = {"case": c["case"], "file": c["file"], "format": c["format"], "scrub_exit": rc}
        if rc != 0:
            errs.append(f"{c['file']}: scrub exit {rc}")
            rows.append(row)
            continue
        a, b = src.read_bytes(), dst.read_bytes()
        La, Lb = cl.layout(a), cl.layout(b)
        leaked = []
        for can in c["canaries"]:
            total_canaries += 1
            if cl.scan_canary([dst], dst, can["value"], Lb) or utf16_hits(b, can["value"]):
                leaked.append(can["field"])
        mask = ann_bytes_mask(a, La)
        samples_same = len(a) == len(b) and all(a[i] == b[i] for i in range(len(a)) if not mask[i])
        expected_tags = sorted((float(x["onset"]), t) for x in c["annotations"] for t in x["texts"] if t in TAGS)
        loads = cl.try_load(dst)
        try:
            got_tags = tag_onsets_edfio(dst)
        except Exception as ex:  # noqa: BLE001
            got_tags = f"ERROR {type(ex).__name__}: {ex}"
        row.update(
            n_canaries=len(c["canaries"]),
            canaries_found_after_scrub=leaked,
            size_equal=len(a) == len(b),
            version_field_after=b[:8].hex(),
            version_field_unchanged=a[:8] == b[:8],
            reserved_after=b[192:236].decode("latin-1").rstrip(),
            signal_sha256_in=cl.signal_sha256(a, La),
            signal_sha256_out=cl.signal_sha256(b, Lb),
            sample_bytes_identical=samples_same,
            output_layout_consistent=bool(Lb and Lb["consistent"]),
            clinical_tags_expected=expected_tags,
            clinical_tags_edfio=got_tags,
            loads={k: v["status"] for k, v in loads.items()},
        )
        checks = {
            "no canary": not leaked,
            "size": row["size_equal"],
            "version": row["version_field_unchanged"],
            "signal sha": row["signal_sha256_in"] == row["signal_sha256_out"] and row["signal_sha256_in"],
            "samples": samples_same,
            "layout": row["output_layout_consistent"],
            "tags at onsets (edfio)": [list(x) for x in expected_tags] == [list(x) for x in got_tags]
            if isinstance(got_tags, list) else False,
            "edfio loads": loads["edfio"]["status"] != "ERROR",
            "mne loads": loads["mne"]["status"] != "ERROR",
        }
        row["checks"] = {k: bool(v) for k, v in checks.items()}
        for k, v in row["checks"].items():
            if not v:
                errs.append(f"{c['file']}: {k}")
        rows.append(row)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        doc = {
            "tool": f"edf-privacy-audit {__version__}",
            "readers": {"edfio": edfio.__version__, "mne": mne.__version__},
            "keep_vocab": manifest["clinical_tags"],
            "canaries_total": total_canaries,
            "canaries_found_after_scrub": sum(len(r.get("canaries_found_after_scrub", [])) for r in rows),
            "rows": rows,
            "failures": errs,
        }
    res_path.parent.mkdir(parents=True, exist_ok=True)
    res_path.write_text(json.dumps(doc, indent=2) + "\n")
    for r in rows:
        print(f"{r['file']:24s} exit={r['scrub_exit']} canaries_left={len(r.get('canaries_found_after_scrub', []))}"
              f"/{r.get('n_canaries', '-')} sig_eq={r.get('signal_sha256_in') == r.get('signal_sha256_out')} "
              f"tags={'ok' if r.get('checks', {}).get('tags at onsets (edfio)') else 'FAIL'} loads={r.get('loads')}")
    print(f"check_scrub: canaries {doc['canaries_found_after_scrub']}/{total_canaries} found after scrub; "
          f"failures={len(errs)}")
    for e in errs:
        print("  FAIL:", e)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
