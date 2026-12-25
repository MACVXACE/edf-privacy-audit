"""Deterministic parity + fuzz corpus for the epa-2.1 engines (Python and web/TypeScript). Stdlib only.

Writes the named cases of testkit/parity/spec.json, a seeded mutant corpus and, with --goldens, the Python
engine's normalized output for every file (goldens.json). The TypeScript engine (web/test/parity.test.ts) must
reproduce goldens.json exactly; both engines are separately tested against the hand-written spec.json.

Usage:
  python -I testkit/gen_parity_corpus.py [--out testkit/parity/build] [--mutants 200] [--seed 20261225]
                                         [--goldens] [--check-manifest]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "src"))

import gen_audit_cases as gac  # noqa: E402  (c1-c6 builder; unchanged)

SPEC = HERE / "parity" / "spec.json"
COMMITTED_MANIFEST = HERE / "parity" / "corpus_manifest.json"
DEMO = ["Sleep stage W", "Seizure", "Photic 10Hz"]


# ------------------------------------------------------------------------------------------------ builder
def fld(v, w: int) -> bytes:
    b = v if isinstance(v, bytes) else str(v).encode("ascii")
    if len(b) > w:
        raise ValueError(f"field overflow {b!r} > {w}")
    return b.ljust(w, b" ")


def tk(onset: str, *extra: bytes) -> bytes:
    """Timekeeping TAL: +onset 0x14 0x14 [extra 0x14]* 0x00"""
    return onset.encode() + b"\x14\x14" + b"".join(e + b"\x14" for e in extra) + b"\x00"


def tal(onset: str, *descs: bytes, dur: str | None = None) -> bytes:
    s = onset.encode() + ((b"\x15" + dur.encode()) if dur else b"") + b"\x14"
    return s + b"".join(d + b"\x14" for d in descs) + b"\x00"


def make(*, bdf=False, version=None, patient=b"X X X X", recording=b"Startdate X X X X", startdate=b"01.01.85",
         starttime=b"00.00.00", hb=None, reserved=None, nrec=None, duration=b"1", ns_field=None,
         signals=None, ann_texts=None, extra=b"", nsamp_override=None) -> bytes:
    """Build an EDF(+)/BDF(+) file. ``ann_texts`` is a list (one per record) of lists (one per annotation
    signal) of span bytes. Non-annotation samples are a deterministic byte pattern."""
    bps = 3 if bdf else 2
    if signals is None:
        signals = [dict(label="EEG Fpz-Cz", ns=8), dict(label=("BDF" if bdf else "EDF") + " Annotations", ns=32)]
    if ann_texts is None:
        ann_texts = [[tk(f"+{r}")] for r in range(5)]
    ns = len(signals)
    hdr = (version if version is not None else (b"\xffBIOSEMI" if bdf else fld("0", 8)))
    hdr += fld(patient, 80) + fld(recording, 80) + fld(startdate, 8) + fld(starttime, 8)
    hdr += fld(hb if hb is not None else 256 * (ns + 1), 8)
    hdr += fld(reserved if reserved is not None else (b"BDF+C" if bdf else b"EDF+C"), 44)
    hdr += fld(nrec if nrec is not None else len(ann_texts), 8) + fld(duration, 8)
    hdr += fld(ns_field if ns_field is not None else ns, 4)
    dmin, dmax = (-8388608, 8388607) if bdf else (-32768, 32767)
    rows = [("label", 16, ""), ("transducer", 80, ""), ("dim", 8, "uV"), ("pmin", 8, -500), ("pmax", 8, 500),
            ("dmin", 8, dmin), ("dmax", 8, dmax), ("prefilter", 80, ""), ("ns", 8, None), ("reserved", 32, "")]
    for key, w, default in rows:
        for i, s in enumerate(signals):
            v = s.get(key, default)
            if key == "ns" and nsamp_override is not None and i in nsamp_override:
                v = nsamp_override[i]
            hdr += fld(v, w)
    data = b""
    for r, spans in enumerate(ann_texts):
        k = 0
        for i, s in enumerate(signals):
            n = s["ns"] * bps
            if s["label"].endswith("Annotations"):
                span = spans[k] if k < len(spans) else b""
                k += 1
                if len(span) > n:
                    raise ValueError("TAL overflow")
                data += span.ljust(n, b"\x00")
            else:
                data += bytes((r * 31 + i * 7 + j) % 251 for j in range(n))
    return hdr + data + extra


# ------------------------------------------------------------------------------------------------ cases
def named_cases(out: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    with tempfile.TemporaryDirectory() as td:
        sys_argv = sys.argv
        sys.argv = ["gen_audit_cases.py", td]
        try:
            import contextlib
            import io

            with contextlib.redirect_stdout(io.StringIO()):
                gac.main()
        finally:
            sys.argv = sys_argv
        c = {p.name[:2]: p.read_bytes() for p in Path(td).glob("c*_*.*df")}
    files["P1_c1_header.edf"] = c["c1"]
    files["P2_c2_signalhdr.edf"] = c["c2"]
    files["P3_c3_tal.edf"] = c["c3"]
    files["P4_c4_edfD_gap.edf"] = c["c4"]
    files["P5_c5_rec0tk.edf"] = c["c5"]
    files["P6_c6_bdfC_all.bdf"] = c["c6"]
    files["P8_clean_edfC.edf"] = make()

    # P13: two annotation signals, text only in the second
    sig2 = [dict(label="EEG Fpz-Cz", ns=8), dict(label="EDF Annotations", ns=32), dict(label="EDF Annotations", ns=24)]
    files["P13_two_ann_signals.edf"] = make(signals=sig2, ann_texts=[
        [tk(f"+{r}"), tal(f"+{r}.5", b"Nurse ZQP13SECRET called family") if r == 2 else b""] for r in range(5)])
    # P14: text inside the timekeeping TAL of record 5
    files["P14_text_in_timekeeping_rec5.edf"] = make(ann_texts=[
        [tk(f"+{r}", b"ZQP14ROOM12B") if r == 5 else tk(f"+{r}")] for r in range(8)])
    # P15: NFD spelling in the file; the vocab holds the NFC spelling
    nfd = "Re\u0301veil".encode("utf-8")
    files["P15_nfd_vs_nfc.edf"] = make(ann_texts=[[tk("+0") + tal("+0.5", nfd)]] + [[tk(f"+{r}")] for r in range(1, 5)])

    # F1: 0xFF + 7 bytes that are not BIOSEMI
    files["F1_ff_not_biosemi.bdf"] = make(version=b"\xffXXXXXXX")
    # F2: header says 1 record, file holds 2, text in record 2
    files["F2_nrec1_but_2_records.edf"] = make(nrec=1, ann_texts=[[tk("+0")], [tk("+1") + tal("+1.2", b"ZQF2HIDDEN")]])
    # F3: n_records = -1 plus a partial trailing record holding text
    full = make(nrec=-1, ann_texts=[[tk("+0")], [tk("+1")]])
    files["F3_nrec_minus1_partial.edf"] = full + bytes(16) + b"+2\x14ZQF3SECRET\x14\x00"
    # F4: header geometry
    files["F4a_hb_mismatch.edf"] = make(hb=1024)
    files["F4b_ns_zero.edf"] = make(ns_field=0)
    files["F4c_ns_negative.edf"] = make(ns_field=-2)
    files["F4d_ns_plus_sign.edf"] = make(ns_field="+2")
    files["F4e_ns_decimal.edf"] = make(ns_field="2.0")
    # F5: impossible sample counts; file under 256 bytes
    files["F5a_nsamp_zero.edf"] = make(nsamp_override={0: 0})
    files["F5b_nsamp_negative.edf"] = make(nsamp_override={0: -4})
    files["F5c_under_256_bytes.edf"] = make()[:100]
    # F6: unterminated TAL filling the span
    files["F6_unterminated_tal.edf"] = make(ann_texts=[[tk("+0") + (b"+0.5\x14ZQF6NOTE" + b"A" * 64)[:59]]]
                                            + [[tk(f"+{r}")] for r in range(1, 5)])
    # F7: text hidden after the zero padding
    files["F7_text_after_padding.edf"] = make(ann_texts=[[tk("+0") + bytes(20) + b"ZQF7HIDDEN"]]
                                              + [[tk(f"+{r}")] for r in range(1, 5)])
    # F8a: record 3 starts with a TAL whose first annotation is not empty
    files["F8a_timekeeping_missing.edf"] = make(ann_texts=[[tal("+3", b"ZQF8NOTE") if r == 3 else tk(f"+{r}")]
                                                           for r in range(5)])
    # F8b: decreasing EDF+D record onsets
    files["F8b_decreasing_onsets.edf"] = make(reserved=b"EDF+D", ann_texts=[[tk(o)] for o in ("+0", "+1", "+5", "+3")])
    # F9a: invalid UTF-8 in a TAL; F9b: Latin-1 byte in the patient field
    files["F9a_tal_invalid_utf8.edf"] = make(ann_texts=[[tk("+0") + tal("+0.5", b"bad \xc3\x28 text")]]
                                             + [[tk(f"+{r}")] for r in range(1, 5)])
    files["F9b_latin1_patient.edf"] = make(patient=b"X X X Ren\xe9")
    # F10: startdate classes
    files["F10a_startdate_yy.edf"] = make(startdate=b"14.03.yy")
    files["F10b_startdate_85.01.01.edf"] = make(startdate=b"85.01.01")
    files["F10c_startdate_31.02.99.edf"] = make(startdate=b"31.02.99")
    files["F10d_startdate_1.1.85.edf"] = make(startdate=b"1.1.85")
    files["F10e_startdate_xx.xx.xx.edf"] = make(startdate=b"xx.xx.xx")
    files["F10f_startdate_01.01.01.edf"] = make(startdate=b"01.01.01")
    # F11: BDF+ TAL that ends mid-sample (span 3*21 = 63 bytes; TAL lengths not multiples of 3)
    files["F11_bdf_tal_mid_sample.bdf"] = make(bdf=True, signals=[dict(label="EEG Fpz-Cz", ns=8),
                                                                    dict(label="BDF Annotations", ns=21)],
                                               ann_texts=[[tk("+0") + tal("+0.25", b"Sleep stage W", dur="5")]]
                                               + [[tk(f"+{r}")] for r in range(1, 4)])
    # F12a: one 1 MiB description; F12b: 80-byte patient field of 1-1-1-...
    big = 1024 * 1024
    files["F12a_1MiB_description.edf"] = make(
        signals=[dict(label="EEG Fpz-Cz", ns=8), dict(label="EDF Annotations", ns=(big + 64) // 2)],
        ann_texts=[[tk("+0") + tal("+0.5", b"Q" * big)]])
    files["F12b_patient_1-1-1.edf"] = make(patient=(b"1-" * 40)[:80])
    # F13: a clean file whose *name* carries a date and a subject label
    files["sub-01_ses-20240315_task-rest_eeg.edf"] = make()

    # Sidecars
    lines = ["Brain Vision Data Exchange Marker File, Version 1.0", "", "[Common Infos]", "Codepage=UTF-8",
             "DataFile=sub-01_task-rest_eeg.eeg", "", "[Marker Infos]",
             "Mk1=New Segment,,1,1,0,20240315093000000000"]
    lines += [f"Mk{i}=Stimulus,S  1,{i * 250},1,0" for i in range(2, 402)]
    lines += ["Mk402=Comment,ZQP10COMMENT,100750,1,0", ""]
    files["P10_markers.vmrk"] = "\r\n".join(lines).encode()
    files["P11_iso_scans.tsv"] = b"filename\tacq_time\neeg/sub-01_task-rest_eeg.edf\t2024-03-15T09:30:00\n"
    files["P12_na_scans.tsv"] = b"filename\tacq_time\neeg/sub-01_task-rest_eeg.edf\tn/a\n"

    # P9: c1-c6 scrubbed by the Python engine with the demo vocab
    from edf_privacy_audit.scrub import scrub_file

    with tempfile.TemporaryDirectory() as td:
        for tag, name in (("c1", "P1_c1_header.edf"), ("c2", "P2_c2_signalhdr.edf"), ("c3", "P3_c3_tal.edf"),
                          ("c4", "P4_c4_edfD_gap.edf"), ("c5", "P5_c5_rec0tk.edf"), ("c6", "P6_c6_bdfC_all.bdf")):
            src = Path(td) / name
            src.write_bytes(files[name])
            dst = Path(td) / f"P9_scrubbed_{tag}{src.suffix}"
            rep = scrub_file(src, dst, keep_vocab=[t.encode() for t in DEMO])
            if rep.status != "scrubbed":
                raise SystemExit(f"P9 scrub of {name} refused: {rep.reason}")
            files[dst.name] = dst.read_bytes()
    return files


# ------------------------------------------------------------------------------------------------ mutants
MUTATION_OPS = ("flip_any", "flip_header", "flip_ann", "truncate", "dup_record", "drop_record", "set_nrec",
                "inject_text", "zero_run", "random_run", "flip_version")


def mutate(rng: random.Random, b: bytes) -> tuple[bytes, list[str]]:
    b = bytearray(b)
    ops = []
    for _ in range(rng.randint(1, 3)):
        op = rng.choice(MUTATION_OPS)
        ops.append(op)
        n = len(b)
        try:
            ns = int(bytes(b[252:256]).strip())
            hb = 256 * (ns + 1)
        except ValueError:
            ns, hb = 2, 768
        if op == "flip_any" and n:
            i = rng.randrange(n)
            b[i] = rng.randrange(256)
        elif op == "flip_header":
            i = rng.randrange(min(n, max(hb, 1)))
            b[i] = rng.choice(b" 0123456789+-.\x00\x14\xffXAZ")
        elif op == "flip_ann" and n > hb:
            i = rng.randrange(hb, n)
            b[i] = rng.choice(b"\x00\x14\x15+-.0123456789AZ\xc3\xe9 ")
        elif op == "truncate" and n > 1:
            del b[rng.randrange(1, n):]
        elif op == "dup_record" and n > hb:
            r = rng.randrange(hb, n)
            b += b[hb:r][: max(1, (n - hb) // 4)]
        elif op == "drop_record" and n > hb + 8:
            a = rng.randrange(hb, n - 1)
            del b[a : a + rng.randint(1, 64)]
        elif op == "set_nrec":
            b[236:244] = fld(rng.choice([-1, -2, 0, 1, 3, 99, 99999999]), 8)
        elif op == "inject_text" and n > hb + 16:
            i = rng.randrange(hb, n - 12)
            b[i : i + 11] = b"+9\x14ZQMUT\x14\x00"[:11]
        elif op == "zero_run" and n > 8:
            i = rng.randrange(n)
            ln = rng.randint(1, 32)
            b[i : i + ln] = bytes(len(b[i : i + ln]))
        elif op == "random_run" and n > 8:
            i = rng.randrange(n)
            ln = rng.randint(1, 24)
            b[i : i + ln] = bytes(rng.randrange(256) for _ in range(len(b[i : i + ln])))
        elif op == "flip_version" and n >= 8:
            b[0:8] = rng.choice([b"0       ", b"\xffBIOSEMI", b"\xffBIOSEMX", b"1       ", b"0\x00\x00\x00\x00\x00\x00\x00"])
    return bytes(b), ops


# ------------------------------------------------------------------------------------------------ goldens
def normalize_scan(rep) -> dict:
    return {
        "format": rep.format,
        "is_plus": rep.is_plus,
        "n_signals": rep.n_signals,
        "n_records": rep.n_records,
        "audit_status": rep.audit_status,
        "allowlisted": rep.allowlisted,
        "coverage": rep.coverage,
        "findings": sorted(
            ({"code": f.code, "severity": f.severity, "location": f.location,
              "spans": [list(s) for s in f.spans], "span_count": f.span_count} for f in rep.findings),
            key=lambda d: (d["code"], d["location"]),
        ),
    }


def normalize_bom(bom: dict) -> dict:
    bom = json.loads(json.dumps(bom))
    bom.pop("serialNumber", None)
    bom["metadata"].pop("timestamp", None)
    for t in bom["metadata"]["tools"]["components"]:
        t.pop("version", None)
    return bom


def goldens_for(path: Path, vocab: list[str]) -> dict:
    from edf_privacy_audit.databom import generate_databom
    from edf_privacy_audit.layout import LayoutError
    from edf_privacy_audit.scanner import scan_file
    from edf_privacy_audit.scrub import scrub_file

    v = [t.encode("utf-8") for t in vocab]
    g: dict = {}
    if path.suffix.lower() in (".edf", ".bdf"):
        try:
            g["scan"] = normalize_scan(scan_file(path, keep_vocab=v))
        except LayoutError as exc:
            g["scan"] = {"error": "LayoutError", "message": str(exc)}
        if "error" not in g["scan"]:
            with tempfile.TemporaryDirectory() as td:
                dst = Path(td) / ("out" + path.suffix)
                rep = scrub_file(path, dst, keep_vocab=v)
                g["scrub"] = {"status": rep.status, "refused_codes": rep.refused_codes, "checks": rep.checks,
                              "signal_sha256_in": rep.signal_sha256_in, "signal_sha256_out": rep.signal_sha256_out,
                              "output_sha256": rep.output_sha256, "timekeeping_onsets": rep.timekeeping_onsets,
                              "removed_descriptions": rep.removed_descriptions, "kept": rep.kept,
                              "header_fields_rewritten": rep.header_fields_rewritten,
                              "signal_fields_blanked": rep.signal_fields_blanked}
    g["databom"] = normalize_bom(generate_databom(path, keep_vocab=v, redact_paths=True, tool_version="x"))
    return g


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(HERE / "parity" / "build"))
    ap.add_argument("--mutants", type=int, default=200)
    ap.add_argument("--seed", type=int, default=20261225)
    ap.add_argument("--goldens", action="store_true")
    ap.add_argument("--check-manifest", action="store_true")
    ap.add_argument("--write-manifest", action="store_true")
    a = ap.parse_args()
    out = Path(a.out)
    (out / "named").mkdir(parents=True, exist_ok=True)
    (out / "mutants").mkdir(parents=True, exist_ok=True)

    named = named_cases(out)
    for name, b in named.items():
        (out / "named" / name).write_bytes(b)
    rng = random.Random(a.seed)
    bases = ["P1_c1_header.edf", "P2_c2_signalhdr.edf", "P3_c3_tal.edf", "P4_c4_edfD_gap.edf",
             "P5_c5_rec0tk.edf", "P6_c6_bdfC_all.bdf", "P8_clean_edfC.edf", "P13_two_ann_signals.edf"]
    mutants = {}
    for i in range(a.mutants):
        base = rng.choice(bases)
        b, ops = mutate(rng, named[base])
        name = f"M{i:03d}_{base.split('_')[0]}{Path(base).suffix}"
        (out / "mutants" / name).write_bytes(b)
        mutants[name] = {"base": base, "ops": ops, "sha256": sha(b)}

    manifest = {
        "seed": a.seed,
        "n_mutants": a.mutants,
        "named": {k: sha(v) for k, v in sorted(named.items())},
        "mutants": mutants,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    if a.write_manifest:
        COMMITTED_MANIFEST.write_text(json.dumps(manifest, indent=1) + "\n")
    if a.check_manifest:
        want = json.loads(COMMITTED_MANIFEST.read_text())
        if want != manifest:
            bad = [k for k in want["named"] if want["named"].get(k) != manifest["named"].get(k)]
            bad += [k for k in want["mutants"] if want["mutants"].get(k) != manifest["mutants"].get(k)]
            print(f"corpus differs from {COMMITTED_MANIFEST.name}: {bad[:10]}", file=sys.stderr)
            return 1
        print(f"corpus matches {COMMITTED_MANIFEST.name}: {len(named)} named files, {a.mutants} mutants")

    if a.goldens:
        spec = json.loads(SPEC.read_text())
        gold = {"ruleset": spec["ruleset"], "cases": {}, "mutants": {}}
        for c in spec["cases"]:
            gold["cases"][c["id"]] = goldens_for(out / "named" / c["file"], spec["vocabs"][c["vocab"]])
        for name in mutants:
            gold["mutants"][name] = goldens_for(out / "mutants" / name, DEMO)
        (out / "goldens.json").write_text(json.dumps(gold, indent=1, sort_keys=True) + "\n")
        print(f"goldens: {len(gold['cases'])} spec cases, {len(gold['mutants'])} mutants")
    print(f"wrote {len(named)} named files and {a.mutants} mutants to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
