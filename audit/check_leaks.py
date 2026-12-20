"""Scan anonymizer outputs for planted canaries; write results JSON + Markdown report.

Reads the run record produced by audit/run_audit.py; never re-runs any anonymizer.

Usage: python -I audit/check_leaks.py <cases-dir> <work-dir> <results-dir>
"""
import datetime
import hashlib
import json
import platform
import subprocess
import sys
import warnings
from pathlib import Path

import edfio
import mne
import mne_bids

ROOT = Path(__file__).resolve().parent.parent
PRERAU = ROOT / "ext/prerau_git/EDF_deidentify_toolbox"
PHYSIONET_C = ROOT / "ext/physionet_edfanon/edf-anonymize.c"
CLEAN_EEG = ROOT / "ext/clean_eeg"
TOOLS_PY = ROOT / ".venv-tools/bin/python"
TOOLS_SITE = next(iter(sorted((ROOT / ".venv-tools/lib").glob("python3.*/site-packages"))), ROOT / ".venv-tools")
ENCODINGS = ("ascii", "utf-8", "latin-1")
TAGS = ("Sleep stage W", "Seizure", "Photic 10Hz")
MAIN_FIELDS = [("version", 8), ("patient", 80), ("recording", 80), ("startdate", 8), ("starttime", 8),
               ("header_bytes", 8), ("reserved", 44), ("n_records", 8), ("duration", 8), ("n_signals", 4)]
SIG_FIELDS = [("label", 16), ("transducer", 80), ("physdim", 8), ("physmin", 8), ("physmax", 8),
              ("digmin", 8), ("digmax", 8), ("prefiltering", 80), ("n_samples", 8), ("reserved", 32)]
ANN_LABELS = ("EDF Annotations", "BDF Annotations")
CONTROL = "INPUT_CONTROL (no anonymizer)"
MANIFEST = {}  # filled in main(); clean_eeg_findings needs canary order (first / middle / last name parts)


# ---------------------------------------------------------------- EDF layout (stdlib)
def layout(b: bytes):
    try:
        ns = int(b[252:256].decode("latin-1"))
        hb = int(b[184:192].decode("latin-1"))
        nrec = int(b[236:244].decode("latin-1"))
        bps = 3 if b[0] == 0xFF else 2
        f = {}
        off = 256
        for name, w in SIG_FIELDS:
            f[name] = [b[off + w * i: off + w * (i + 1)].decode("latin-1").strip() for i in range(ns)]
            off += w * ns
        nsamp = [int(x) for x in f["n_samples"]]
        rec = sum(nsamp) * bps
        return dict(ns=ns, hb=hb, nrec=nrec, bps=bps, labels=f["label"], nsamp=nsamp, rec_size=rec,
                    consistent=(hb == 256 * (ns + 1) and rec > 0 and len(b) - hb == nrec * rec),
                    version=b[0:8].decode("latin-1"), reserved=b[192:236].decode("latin-1").rstrip(),
                    patient=b[8:88].decode("latin-1").rstrip(), recording=b[88:168].decode("latin-1").rstrip(),
                    startdate=b[168:176].decode("latin-1"), starttime=b[176:184].decode("latin-1"))
    except (ValueError, IndexError):
        return None


def region(o: int, L) -> str:
    if L is None:
        return f"offset {o} (unparseable header)"
    if o < 256:
        a = 0
        for name, w in MAIN_FIELDS:
            if o < a + w:
                return f"main_header.{name}"
            a += w
    if o < L["hb"]:
        a = 256
        for name, w in SIG_FIELDS:
            if o < a + w * L["ns"]:
                i = (o - a) // w
                return f"signal_header[{L['labels'][i] if i < len(L['labels']) else i}].{name}"
            a += w * L["ns"]
    rel = o - L["hb"]
    r, within = divmod(rel, L["rec_size"]) if L["rec_size"] else (0, rel)
    a = 0
    for lab, n in zip(L["labels"], L["nsamp"]):
        if within < a + n * L["bps"]:
            kind = "TAL" if lab in ANN_LABELS else f"signal[{lab}]"
            return f"data_record[{r}].{kind}"
        a += n * L["bps"]
    return "beyond_layout"


def signal_sha256(b: bytes, L):
    if L is None or not L["rec_size"]:
        return None
    h = hashlib.sha256()
    n = min(L["nrec"], (len(b) - L["hb"]) // L["rec_size"])
    for r in range(n):
        base = L["hb"] + r * L["rec_size"]
        a = 0
        for lab, ns in zip(L["labels"], L["nsamp"]):
            if lab not in ANN_LABELS:
                h.update(b[base + a: base + a + ns * L["bps"]])
            a += ns * L["bps"]
    return h.hexdigest()


def tal_bytes(b: bytes, L):
    """Concatenated annotation-signal bytes of every data record (None if the layout is unusable)."""
    if L is None or not L["rec_size"]:
        return None
    out = bytearray()
    for r in range(min(L["nrec"], (len(b) - L["hb"]) // L["rec_size"])):
        base, a = L["hb"] + r * L["rec_size"], 0
        for lab, ns in zip(L["labels"], L["nsamp"]):
            if lab in ANN_LABELS:
                out += b[base + a: base + a + ns * L["bps"]]
            a += ns * L["bps"]
    return bytes(out)


def tag_status(r, t):
    """'yes' = in the primary output; 'sidecar' = only in an EDF/BDF sidecar the tool wrote; else 'no'."""
    if r["clinical_tags_in_primary"][t]["present"]:
        return "yes"
    if any(n.lower().endswith((".edf", ".bdf")) for n in r["clinical_tags_in_sidecars"][t]):
        return "sidecar"
    return "no"


def relp(p) -> str:
    p = Path(p)
    p = p if p.is_absolute() else ROOT / p
    return str(p.resolve().relative_to(ROOT))


# ---------------------------------------------------------------- scanning
def find_all(text: str, needle: str):
    out, i = [], text.find(needle)
    while i >= 0:
        out.append(i)
        i = text.find(needle, i + 1)
    return out


def scan_canary(files, primary, value, L, suffix=""):
    hits = []
    for f in files:
        data = f.read_bytes()
        per_enc = {enc: find_all(data.decode(enc, errors="replace").casefold(), value.casefold())
                   for enc in ENCODINGS}
        if any(per_enc.values()):
            rel = f.name if f == primary else f"sidecar:{f.name}"
            regs = sorted({region(o, L) + suffix for o in per_enc["latin-1"]}) if f == primary else [rel]
            hits.append(dict(file=rel, regions=regs, latin1_byte_offsets=per_enc["latin-1"],
                             count_by_encoding={k: len(v) for k, v in per_enc.items()}))
    return hits


def try_load(p: Path):
    res = {}
    bdf = p.suffix.lower() == ".bdf"
    for name in ("mne", "edfio"):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            try:
                if name == "mne":
                    raw = (mne.io.read_raw_bdf if bdf else mne.io.read_raw_edf)(p, preload=True)
                    seen = list(raw.annotations.description)
                else:
                    e = (edfio.read_bdf if bdf else edfio.read_edf)(p)
                    seen = [a.text for a in e.annotations]
                res[name] = dict(status="PASS_WITH_WARNINGS" if w else "PASS",
                                 warnings=sorted({str(x.message)[:300] for x in w}),
                                 tags_seen=[t for t in TAGS if any(t in s for s in seen)])
            except Exception as ex:  # noqa: BLE001
                res[name] = dict(status="ERROR", error=f"{type(ex).__name__}: {str(ex)[:300]}")
    return res


def found_in(files, canaries):
    return [c["value"] for c in canaries if scan_canary(files, None, c["value"], None)]


def aux_scans(run, case, src_b):
    """Extra locations a run touched besides its output directory (clean_eeg only)."""
    aux = {}
    for key, name in (("raw_annotation_dump_dir", "raw_annotation_dump"), ("tmp_dir", "tmp_dir")):
        if run.get(key):
            d = Path(run[key])
            files = sorted(f for f in d.rglob("*") if f.is_file()) if d.is_dir() else []
            aux[name] = dict(dir=relp(d), files=[f.name for f in files], canaries_found=found_in(files, case["canaries"]))
    if run["status"] != "RAN" and run.get("input_copy"):  # in-place tools: what a failed run leaves behind
        out, inp = (ROOT / run["out_dir"]).resolve(), Path(run["input_copy"])
        files = sorted(f for f in out.rglob("*") if f.is_file() and f != inp
                       and "quarantine" not in f.relative_to(out).parts)
        by_file = {f.name: found_in([f], case["canaries"]) for f in files}
        aux["left_outside_quarantine"] = dict(dir=relp(out), files=[f.name for f in files],
                                              canaries_found=found_in(files, case["canaries"]),
                                              canaries_by_file={k: v for k, v in by_file.items() if v})
        aux["quarantined"] = [Path(q).name for q in run.get("quarantined", [])]
        if inp.exists():
            b, L = inp.read_bytes(), layout(src_b)
            diff = [i for i in range(min(len(b), len(src_b))) if b[i] != src_b[i]]
            aux["input_file_changed_in_place"] = sorted({region(i, L) for i in diff}) + (
                ["file length"] if len(b) != len(src_b) else [])
    return aux


def evaluate(tool, case, run, cases_dir: Path):
    src = cases_dir / case["file"]
    src_b = src.read_bytes()
    row = dict(tool=tool, case=case["case"], file=case["file"], format=case["format"], status=run["status"])
    aux = aux_scans(run, case, src_b)
    if aux:
        row["aux"] = aux
    if run["status"] != "RAN":
        row.update({k: run[k] for k in ("reason", "error") if k in run})
        return row
    primary = (ROOT / run["primary_output"]).resolve()
    out_dir = (ROOT / run["out_dir"]).resolve() if tool != CONTROL else src.parent
    files = [primary] if tool == CONTROL else sorted(p for p in out_dir.rglob("*") if p.is_file())
    b = primary.read_bytes()
    L, Lin = layout(b), layout(src_b)
    # Region labels: if the output's own header no longer describes its bytes (e.g. a BDF whose
    # version field was overwritten) but everything after the header is unchanged, map offsets
    # with the input layout and say so in the label.
    Lmap, suffix = L, ""
    if not (L and L["consistent"]) and Lin and b[Lin["hb"]:] == src_b[Lin["hb"]:]:
        Lmap, suffix = Lin, " (mapped via input layout)"
    cans = []
    for c in case["canaries"]:
        hits = scan_canary(files, primary, c["value"], Lmap, suffix)
        cans.append(dict(**c, leaked=bool(hits), hits=hits))
    tags = {t: find_all(b.decode("latin-1"), t) for t in TAGS}
    sin, sout = signal_sha256(src_b, Lin), signal_sha256(b, L)
    tin, tout = tal_bytes(src_b, Lin), tal_bytes(b, Lmap)
    row.update(
        primary_output=str(primary.relative_to(ROOT)),
        output_files={str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
        tool_note=run.get("note", "").replace(str(ROOT) + "/", ""), tool_warnings=run.get("warnings", []),
        canaries=cans, n_canaries=len(cans), n_leaked=sum(c["leaked"] for c in cans),
        leaked_groups=sorted({c["group"] for c in cans if c["leaked"]}),
        leak_regions=sorted({r for c in cans for h in c["hits"] for r in h["regions"]}),
        clinical_tags_in_primary={t: dict(present=bool(o), regions=sorted({region(x, Lmap) + suffix for x in o})) for t, o in tags.items()},
        signal_sha256_in=sin, signal_sha256_out=sout, signal_sha256_match=(sin == sout and sin is not None),
        output_layout_consistent=bool(L and L["consistent"]),
        tal_bytes_identical_to_input=(tin is not None and tin == tout),
        canaries_in_primary_tal=sum(any(h["file"] == primary.name and any(".TAL" in g for g in h["regions"])
                                        for h in c["hits"]) for c in cans),
        bytes_after_header_identical_to_input=(Lin is not None and b[Lin["hb"]:] == src_b[Lin["hb"]:]),
        header_after=None if L is None else {k: L[k] for k in ("version", "patient", "recording", "startdate",
                                                                "starttime", "reserved", "bps")},
        clinical_tags_in_sidecars={t: sorted(f.name for f in files if f != primary and t in f.read_bytes().decode("latin-1"))
                                   for t in TAGS},
        output_loads=try_load(primary),
    )
    return row


# ---------------------------------------------------------------- provenance
def sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except Exception as ex:  # noqa: BLE001
        return f"UNAVAILABLE ({ex})"


def provenance():
    return dict(
        generated_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        python=sys.version.split()[0], platform=platform.platform(),
        packages={"mne": mne.__version__, "edfio": edfio.__version__, "mne-bids": mne_bids.__version__},
        requirements_txt="testkit/requirements.txt",
        prerau_repo="https://github.com/preraulab/EDF_deidentify_toolbox",
        prerau_commit=sh(["git", "-C", str(PRERAU), "rev-parse", "HEAD"]),
        prerau_commit_date=sh(["git", "-C", str(PRERAU), "log", "-1", "--format=%ci"]),
        physionet_url="https://physionet.org/files/edf-anonymize/1.0.0/edf-anonymize.c",
        physionet_c_sha256=hashlib.sha256(PHYSIONET_C.read_bytes()).hexdigest(),
        compiler=sh(["cc", "--version"]).splitlines()[0], compile_cmd="cc -std=gnu89 -w -O1",
        tools_venv=sh([str(TOOLS_PY), "-I", "-c",
                       "import sys, importlib.metadata as m; print(sys.version.split()[0], *(m.version(p) for p in "
                       "('pyedflib', 'spacy', 'presidio-analyzer', 'en_core_web_sm', 'lunapi')))"]),
        tools_requirements_txt="testkit/requirements-tools.txt",
        clean_eeg_repo="https://github.com/Riley16/clean_eeg",
        clean_eeg_commit=sh(["git", "-C", str(CLEAN_EEG), "rev-parse", "HEAD"]),
        clean_eeg_commit_date=sh(["git", "-C", str(CLEAN_EEG), "log", "-1", "--format=%ci"]),
    )


# ---------------------------------------------------------------- report
CITES = [  # (label, file, first, last) -- lines are read from disk when the report is written
    ("PhysioNet edf-anonymize: reads only the first 1024 bytes into buf, rewrites name/id/date", PHYSIONET_C, 144, 172),
    ("PhysioNet edf-anonymize: reserved-area PHI warning (header bytes 192-235 only)", PHYSIONET_C, 200, 221),
    ("PhysioNet edf-anonymize: remainder of file (signal headers, TALs) copied verbatim", PHYSIONET_C, 223, 227),
    ("Prerau Python: writes only bytes 0-175 (version, patient, recording, startdate)", PRERAU / "Functions/python/EDFdeidentify_function.py", 43, 49),
    ("Prerau Python: output filename always ends in _deidentified.edf", PRERAU / "Functions/python/EDFdeidentify_function.py", 37, 41),
    ("Prerau MATLAB (NOT_EXECUTED_LOCALLY): same 4 header writes", PRERAU / "Functions/matlab/EDF_deidentify.m", 79, 88),
]
SITE = ROOT / ".venv/lib/python{}.{}/site-packages".format(*sys.version_info[:2])
CITES += [
    ("edfio Edf.anonymize: replaces patient, recording, starttime only", SITE / "edfio/edf.py", 814, 820),
    ("mne Raw.anonymize: info + set_meas_date (annotation descriptions not modified)", SITE / "mne/_fiff/meas_info.py", 813, 816),
    ("mne-bids copyfile_edf: copies file, then rewrites header bytes 8-175 only", SITE / "mne_bids/copyfiles.py", 535, 581),
    ("pyedflib anonymize_edf: default replaces patientname and birthdate, then rewrites the file",
     TOOLS_SITE / "pyedflib/highlevel.py", 783, 789),
    ("pyedflib anonymize_edf: body", TOOLS_SITE / "pyedflib/highlevel.py", 827, 838),
]
CE = CLEAN_EEG / "src/clean_eeg"
CITES += [
    ("clean_eeg: annotation text goes through subject-name redaction (Presidio) and gendered-pronoun removal",
     CE / "clean_subject_eeg.py", 370, 379),
    ("clean_eeg: in-place mode moves the file, writes an annotations sidecar, patches the header, clears TALs",
     CE / "clean_subject_eeg.py", 769, 784),
    ("clean_eeg: TAL clearing keeps each record's bytes up to the first \\x14\\x14 and zeroes the rest",
     CE / "modify_edf_inplace.py", 343, 352),
    ("clean_eeg: EDF+D files are relabelled EDF+C in place before loading", CE / "clean_subject_eeg.py", 1488, 1492),
    ("clean_eeg: the relabel itself", CE / "split_discontinuous_edf.py", 124, 138),
    ("clean_eeg: --middle_name takes underscore-joined names", CE / "clean_subject_eeg.py", 1840, 1844),
    ("clean_eeg: log scrubbing registers each middle name separately", CE / "clean_subject_eeg.py", 2090, 2095),
    ("clean_eeg: the log scrub pattern is \\b-anchored (underscore is a word character)", CE / "log.py", 50, 54),
]


def cite_block(label, path, a, z):
    lines = path.read_text(errors="replace").splitlines()
    body = "\n".join(f"{n:4d}  {lines[n - 1]}" for n in range(a, z + 1))
    return f"**{label}** — `{path.relative_to(ROOT)}` L{a}-{z}\n\n```\n{body}\n```\n"


def yn(v):
    return "yes" if v else "no"


def table_rows(rows):
    hdr = ("| Tool | Case | Fmt | Status | Canaries leaked | Leak locations | Sleep stage W | Seizure | Photic 10Hz "
           "| signal_sha256 pre=post | Output loads (mne / edfio) |\n|" + "---|" * 11)
    out = [hdr]
    for r in rows:
        if r["status"] != "RAN":
            out.append(f"| {r['tool']} | {r['case']} | {r['format']} | {r['status']} | — | — | — | — | — | — | — |")
            continue
        locs = "; ".join(r["leak_regions"]) or "none"
        lo = r["output_loads"]
        out.append(
            f"| {r['tool']} | {r['case']} | {r['format']} | RAN | {r['n_leaked']}/{r['n_canaries']} | {locs} "
            f"| {tag_status(r, 'Sleep stage W')} | {tag_status(r, 'Seizure')} | {tag_status(r, 'Photic 10Hz')} "
            f"| {yn(r['signal_sha256_match'])} | {lo['mne']['status']} / {lo['edfio']['status']} |")
    return "\n".join(out)


def compact_rows(rows):
    """Terminal table: short locations."""
    def short(reg):
        star = "*" if "input layout" in reg else ""
        reg = reg.replace(" (mapped via input layout)", "")
        if reg.startswith("main_header."):
            return "hdr." + reg.split(".", 1)[1] + star
        if reg.startswith("signal_header["):
            return "sighdr." + reg.rsplit(".", 1)[1] + star
        if ".TAL" in reg:
            return "TAL" + star
        return reg + star
    ab = {"PASS": "PASS", "PASS_WITH_WARNINGS": "WARN", "ERROR": "ERROR"}
    out = []
    for r in rows:
        if r["status"] != "RAN":
            out.append((r["tool"], r["case"], r["format"], r["status"], "", "", "", "", ""))
            continue
        locs = ",".join(sorted({short(x) for x in r["leak_regions"]})) or "none"
        out.append((r["tool"], r["case"], r["format"], f"{r['n_leaked']}/{r['n_canaries']}", locs,
                    tag_status(r, "Sleep stage W"), tag_status(r, "Seizure"),
                    yn(r["signal_sha256_match"]),
                    "/".join(ab[r["output_loads"][n]["status"]] for n in ("mne", "edfio"))))
    return out


def group_matrix(rows, tools):
    lines = ["| Tool | (a) main header | (b) signal headers | (c) TAL free text | (d) Record-0 timekeeping TAL |",
             "|---|---|---|---|---|"]
    for tool in tools:
        cells = []
        for g in "abcd":
            rs = [r for r in rows if r["tool"] == tool]
            if rs and rs[0]["status"] == "NOT_EXECUTED_LOCALLY":
                cells.append("NOT_EXECUTED_LOCALLY")
                continue
            cs = [c for r in rs if r["status"] == "RAN" for c in r["canaries"] if c["group"] == g]
            cells.append(f"{sum(c['leaked'] for c in cs)}/{len(cs)} leaked" if cs else "—")
        lines.append(f"| {tool} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def observations(rows):
    """Facts derived from the data (no hand-written conclusions)."""
    obs = []
    for r in rows:
        a = r.get("aux", {})
        n = len(r.get("canaries") or [])
        if "raw_annotation_dump" in a and r["status"] == "RAN":
            d = a["raw_annotation_dump"]
            obs.append(f"`{r['tool']}` on `{r['file']}`: main .edf annotation bytes identical to input: "
                       f"{yn(r['tal_bytes_identical_to_input'])}; canaries left inside its TAL bytes: "
                       f"{r['canaries_in_primary_tal']}. Raw pre-redaction dump `{Path(d['dir']).name}/` (written outside "
                       f"the output directory) holds {len(d['canaries_found'])}/{n} canaries.")
        if "left_outside_quarantine" in a:
            lo, ch = a["left_outside_quarantine"], a.get("input_file_changed_in_place")
            obs.append(f"`{r['tool']}` on `{r['file']}`: {r['status']} (`{r.get('error', '')[:160]}`). "
                       f"Quarantined: {', '.join(f'`{q}`' for q in a['quarantined']) or 'nothing'}. Files left outside "
                       f"`quarantine/`: {', '.join(f'`{f}`' for f in lo['files']) or 'none'}; they hold "
                       f"{len(lo['canaries_found'])} planted canaries. Input file changed in place: "
                       f"{'; '.join(ch) if ch else ('no' if ch is not None else 'no (the tool moved it)')}.")
    for r in rows:
        if r["status"] != "RAN" or r["tool"] == CONTROL:
            continue
        ha = r["header_after"] or {}
        if r["format"].startswith("BDF") and ha.get("bps") != 3:
            obs.append(f"`{r['tool']}` on `{r['file']}` (BDF+C input): output version field is "
                       f"`{ha.get('version')!r}` (no 0xFF BIOSEMI marker), output layout consistent with its own "
                       f"header: {yn(r['output_layout_consistent'])}; output file `{Path(r['primary_output']).name}`; "
                       f"bytes after header identical to input: {yn(r['bytes_after_header_identical_to_input'])}.")
        if r["format"].endswith("+D") and not ha.get("reserved", "").startswith(("EDF+D", "BDF+D")):
            obs.append(f"`{r['tool']}` on `{r['file']}` (EDF+D input): output reserved field is "
                       f"`{ha.get('reserved')!r}`; `Photic 10Hz` (post-gap) present in output: "
                       f"{yn(r['clinical_tags_in_primary']['Photic 10Hz']['present'])}.")
        for name, lo in r["output_loads"].items():
            if lo["status"] == "ERROR":
                obs.append(f"`{r['tool']}` on `{r['file']}`: output fails to load in {name}: `{lo['error'][:200]}`")
        for w in r["tool_warnings"]:
            if "Omitted" in w:
                obs.append(f"`{r['tool']}` on `{r['file']}` emitted warning: `{w}`")
        if r["tool_note"] and "WARNING" in r["tool_note"]:
            obs.append(f"`{r['tool']}` on `{r['file']}` stderr: `{' '.join(r['tool_note'].split())}`")
    return obs


def _executed(rows):
    return [r for r in rows if r["status"] == "RAN" and r["tool"] != CONTROL]


def _group_counts(rows, groups):
    runs = [r for r in _executed(rows) if any(c["group"] in groups for c in r["canaries"])]
    leaking = [r for r in runs if any(c["group"] in groups and c["leaked"] for c in r["canaries"])]
    cans = [c for r in runs for c in r["canaries"] if c["group"] in groups]
    return len(leaking), len(runs), sum(c["leaked"] for c in cans), len(cans), runs


def _cases(runs):
    return ", ".join(sorted({r["case"] for r in runs}))


def findings(rows):
    """Headline findings; every number is computed from rows (audit_results.json)."""
    tools = sorted({r["tool"] for r in _executed(rows)})
    out = []
    lr, nr, lc, nc, runs = _group_counts(rows, "cd")
    lr_c, nr_c, _, _, runs_c = _group_counts(rows, "c")
    lr_d, nr_d, _, _, runs_d = _group_counts(rows, "d")
    la, na, lca, nca, runs_a = _group_counts(rows, "a")
    lb, nb, lcb, ncb, runs_b = _group_counts(rows, "b")
    clean_b = sorted({r["tool"] for r in runs_b if not any(c["group"] == "b" and c["leaked"] for c in r["canaries"])})
    clean_cd = sorted({r["tool"] for r in runs} - {r["tool"] for r in runs
                                                  if any(c["group"] in "cd" and c["leaked"] for c in r["canaries"])})
    title = ("Annotation text survives every executed anonymizer." if not clean_cd else
             "Annotation text survives every executed tool configuration except "
             + ", ".join(f"`{x}`" for x in clean_cd) + ".")
    out.append(
        f"**{title}** TAL/Record-0 canaries leaked in **{lr}/{nr}** executed runs "
        f"({len({r['tool'] for r in runs})} tool configurations; cases {_cases(runs)}; {lc}/{nc} canaries): TAL free text "
        f"{lr_c}/{nr_c} runs (cases {_cases(runs_c)}), Record-0 timekeeping-TAL extras {lr_d}/{nr_d} runs "
        f"(cases {_cases(runs_d)}). For comparison, main-header canaries leaked in {la}/{na} runs ({lca}/{nca} canaries); "
        f"signal-header canaries leaked in {lb}/{nb} runs ({lcb}/{ncb} canaries; removed by: {', '.join(clean_b) or 'none'}).")
    for r in _executed(rows):
        ha = r["header_after"] or {}
        if r["format"].startswith("BDF") and ha.get("bps") != 3:
            lo = r["output_loads"]
            out.append(
                f"**`{r['tool']}` corrupts BDF+C input.** On `{r['file']}` the output version field becomes `{ha.get('version')!r}` "
                f"(0xFF`BIOSEMI` marker lost) and the file is written as `{Path(r['primary_output']).name}`; bytes after the header "
                f"are unchanged (identical: {yn(r['bytes_after_header_identical_to_input'])}), so the header now mis-describes "
                f"24-bit data as 16-bit (layout consistent: {yn(r['output_layout_consistent'])}). mne: {lo['mne']['status']}"
                f"{' (' + lo['mne'].get('error', '')[:90] + ')' if lo['mne']['status'] == 'ERROR' else ''}; edfio: "
                f"{lo['edfio']['status']}{' (' + '; '.join(lo['edfio'].get('warnings', []))[:90] + ')' if lo['edfio'].get('warnings') else ''}. "
                f"Canaries leaked: {r['n_leaked']}/{r['n_canaries']}.")
    # denominator: mne-bids runs whose input actually contains TAL/Record-0 canaries
    bids = [r for r in _executed(rows) if r["tool"].startswith("mne-bids")
            and any(c["group"] in "cd" for c in r["canaries"])]
    tsv = [r for r in bids if any(h["file"].endswith("events.tsv") for c in r["canaries"] for h in c["hits"])]
    tsv_c = sum(1 for r in bids for c in r["canaries"] if any(h["file"].endswith("events.tsv") for h in c["hits"]))
    tsv_n = sum(1 for r in bids for c in r["canaries"] if c["group"] in "cd")
    tsv_names = sorted({h["file"].replace("sidecar:", "") for r in bids for c in r["canaries"] for h in c["hits"]
                        if h["file"].endswith("events.tsv")})
    out.append(
        f"**`mne-bids` copies annotation PHI into a plain-text sidecar.** In {len(tsv)}/{len(bids)} mne-bids runs on files with "
        f"TAL/Record-0 canaries "
        f"(cases {_cases(tsv) or '-'}), `{', '.join(tsv_names) or 'events.tsv'}` "
        f"contains {tsv_c}/{tsv_n} TAL/Record-0 canaries, in addition to the TAL inside the .edf/.bdf.")
    for r in _executed(rows):
        if r["format"].endswith("+D") and r["tool"] == "mne_anonymize_export":
            ha = r["header_after"] or {}
            ctrl = next(x for x in rows if x["tool"] == CONTROL and x["case"] == r["case"])
            out.append(
                f"**`mne` drops the EDF+D gap and the post-gap annotation.** For `{r['file']}`, the input control loads in mne with "
                f"`{'; '.join(ctrl['output_loads']['mne'].get('warnings', [])) or 'no warning'}`; the exported file's reserved field is "
                f"`{ha.get('reserved')}` and `Photic 10Hz` present: {yn(r['clinical_tags_in_primary']['Photic 10Hz']['present'])}. "
                f"edfio reads the same input with `Photic 10Hz` visible: "
                f"{yn('Photic 10Hz' in ctrl['output_loads']['edfio'].get('tags_seen', []))}. "
                f"The load-side behaviour is already reported upstream: mne-tools/mne-python#13429.")
    out += clean_eeg_findings(rows)
    return out


def clean_eeg_findings(rows):
    """clean_eeg under its name contract vs. arbitrary free text, plus what its failure paths leave behind."""
    ce = [r for r in rows if r["tool"].startswith("clean_eeg")]
    if not ce:
        return []
    out = []

    def cd(rs):
        cs = [c for r in rs for c in r["canaries"] if c["group"] in "cd"]
        return sum(c["leaked"] for c in cs), len(cs)

    def where(rs):
        return sorted({h["file"].replace("sidecar:", "") for r in rs for c in r["canaries"] if c["group"] in "cd"
                       for h in c["hits"]})

    has_cd = lambda r: any(c["group"] in "cd" for c in r["canaries"])  # noqa: E731
    con = [r for r in ce if r["tool"] == "clean_eeg_name_contract" and r["status"] == "RAN" and has_cd(r)]
    free = [r for r in ce if r["tool"] == "clean_eeg_free_text" and r["status"] == "RAN" and has_cd(r)]
    (a, b), (c, d) = cd(con), cd(free)
    free_files = where(free)
    in_sidecar = bool(free_files) and all(f.endswith("_annotations.edf") for f in free_files)
    title = ("`clean_eeg` removes annotation text it can match to the declared subject name and keeps other free text."
             if b and d and a == 0 and c == d else "`clean_eeg`: declared-name canaries vs. free-text canaries.")
    ran = [r for r in ce if r["status"] == "RAN"]
    tal_clean = [r for r in ran if r["canaries_in_primary_tal"] == 0]
    canaries = {c["case"]: [x["value"] for x in c["canaries"]] for c in MANIFEST["cases"]}

    def in_log(r):  # canary values found in log.out (completed run: scanner hits; failed run: leftover files)
        if r["status"] == "RAN":
            return {x["value"] for x in r["canaries"] if any(h["file"] == "sidecar:log.out" for h in x["hits"])}
        return set(r.get("aux", {}).get("left_outside_quarantine", {}).get("canaries_by_file", {}).get("log.out", []))

    named = [r for r in ce if r["tool"] == "clean_eeg_name_contract"]
    mids = [(r, v) for r in named for v in canaries[r["case"]][1:-1]]
    ends = [(r, v) for r in named for v in (canaries[r["case"]][0], canaries[r["case"]][-1])]
    mid_hit = [(r, v) for r, v in mids if v in in_log(r)]
    end_hit = [(r, v) for r, v in ends if v in in_log(r)]
    out.append(
        f"**{title}** Default in-place mode. With every canary declared as a name part (first, middle, last), "
        f"TAL/Record-0 canaries leaked {a}/{b} (cases {_cases(con) or '-'}). With an unrelated name declared, they leaked "
        f"{c}/{d} (cases {_cases(free) or '-'}), "
        + ("all of them in the `_annotations.edf` sidecar it writes. " if in_sidecar
           else f"in: {', '.join(f'`{f}`' for f in free_files) or 'nowhere'}. ")
        + f"The main .edf kept no canaries in its TAL bytes in {len(tal_clean)}/{len(ran)} completed runs. "
        f"Across all {len(named)} name-contract runs, `log.out` (written into the output directory) still contained "
        f"{len(mid_hit)}/{len(mids)} canaries passed as underscore-joined middle names (cases "
        f"{', '.join(sorted({r['case'] for r, _ in mid_hit})) or '-'}, including failed runs) and {len(end_hit)}/{len(ends)} "
        f"passed as first or last name.")

    q = [r for r in ce if r["status"] == "QUARANTINED"]
    edfd = [r for r in ce if r["format"].endswith("+D") and r.get("aux", {}).get("input_file_changed_in_place")]
    if q or edfd:
        parts = []
        if q:
            left = "; ".join(f"{r['case']}: " + ", ".join(f"`{f}` {len(v)}/{len(canaries[r['case']])}"
                                                         for f, v in r["aux"]["left_outside_quarantine"]["canaries_by_file"].items())
                             for r in q if r["aux"]["left_outside_quarantine"]["canaries_by_file"])
            parts.append(
                f"{len(q)} run(s) exited 0 with the cleaned file moved to `quarantine/` ("
                + "; ".join(f"`{r['tool']}` {r['case']}: {r.get('error', '').split('; ', 1)[-1][:90]}" for r in q)
                + f"). Planted canaries in files left outside `quarantine/`: {left or 'none'}.")
        if edfd:
            ch = sorted({x for r in edfd for x in r["aux"]["input_file_changed_in_place"]})
            parts.append(f"On EDF+D input ({_cases(edfd)}) it failed to load the file after changing it in place "
                         f"({', '.join(ch)}); nothing was de-identified and the changed input stays in the directory.")
        out.append("**`clean_eeg` failure paths leave side effects.** " + " ".join(parts))
    return out


def matrix_table(rows):
    cases = sorted({r["case"] for r in rows})
    fmt = {r["case"]: r["format"] for r in rows}
    tools = list(dict.fromkeys(r["tool"] for r in rows))
    lines = ["| Tool (default settings) | " + " | ".join(f"{c} {fmt[c]}" for c in cases) + " |",
             "|---|" + "---|" * len(cases)]
    for t in tools:
        cells = []
        for c in cases:
            r = next(x for x in rows if x["tool"] == t and x["case"] == c)
            cells.append(r["status"] if r["status"] != "RAN" else f"{r['n_leaked']}/{r['n_canaries']}")
        lines.append(f"| {t} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def readme_block(res):
    p, rows = res["provenance"], res["rows"]
    tags_kept = all(tag_status(r, t) != "no" for r in _executed(rows) for t in ("Sleep stage W", "Seizure"))
    n_exec = len(_executed(rows))
    return f"""### Verified leak table (canaries leaked / planted)

{matrix_table(rows)}

`Sleep stage W` and `Seizure` kept in all {n_exec} completed runs (in the output file, or in the annotations sidecar
`clean_eeg` writes): {yn(tags_kept)}. `ERROR` = the tool stopped with an error; `QUARANTINED` = it exited 0 but moved
its output to `quarantine/`. Per-run locations, signal hashes, reload status and side effects:
[`results/LEAK_AUDIT_REPORT.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/results/LEAK_AUDIT_REPORT.md).

### Key empirical findings

{chr(10).join(f'{i}. {f}' for i, f in enumerate(findings(rows), 1))}

### Pinned versions

| Component | Version |
|---|---|
| Python | {p['python']} |
| mne / edfio / mne-bids | {p['packages']['mne']} / {p['packages']['edfio']} / {p['packages']['mne-bids']} (full freeze: `testkit/requirements.txt`) |
| Prerau `EDF_deidentify_toolbox` | `{p['prerau_commit']}` |
| PhysioNet `edf-anonymize.c` 1.0.0 | sha256 `{p['physionet_c_sha256']}` |
| Compiler | {p['compiler']} |
| `.venv-tools`: Python, pyedflib, spaCy, presidio-analyzer, en_core_web_sm, lunapi | {p['tools_venv']} (full freeze: `testkit/requirements-tools.txt`) |
| `clean_eeg` | `{p['clean_eeg_commit']}` |
"""


def write_report(res, path: Path):
    p = res["provenance"]
    rows = res["rows"]
    tools = list(dict.fromkeys(r["tool"] for r in rows))
    pre = res["precheck"]
    gate = "\n".join(f"| {c['file']} | {c['format'] if 'format' in c else ''} | {c['mne']['gate']} | {c['edfio']['gate']} "
                     f"| {'; '.join(c['mne']['warnings'] + c['edfio']['warnings']) or '—'} |" for c in pre["cases"])
    real = "\n".join(
        f"| {h['file'].replace('.hdr256', '')} | `{h['startdate_raw']}` | {h.get('yy')} | {h.get('year_per_edf_rule')} "
        f"| {yn(h['startdate_format_ok'])} / {yn(h.get('startdate_valid_calendar_date'))} | `{h['reserved'] or '(blank)'}` "
        f"| `{h.get('recording_Startdate_subfield') or '—'}` | {h.get('Startdate_year_matches_startdate_yy', '—')} |"
        for h in res["real_headers"])
    corpus = "\n".join(f"| {c['file']} | {c['format']} | {c['size_bytes']} | {', '.join(c['groups'])} | {len(c['canaries'])} "
                       f"| `{c['sha256'][:16]}…` |" for c in res["manifest"]["cases"])
    md = f"""# EDF privacy-leak audit: full report

> **NON-CLAIMS (read first)**
> - This audit uses **6 synthetic files** made by a stdlib-only generator. It makes **no claim** about any real patient data, dataset, or deployment.
> - "Leaked" means a planted `ZQ`+10-char canary string was found byte-for-byte (case-insensitive; ASCII / UTF-8 / Latin-1 decodes) in a tool's output after it ran with **default settings** (`clean_eeg`: the two configurations in the README's Method section). It does **not** claim the tool is misdocumented. Several tools state their scope in their own source (cited below).
> - Not tested: non-default options, other versions, GUI/binary builds, MATLAB code (`NOT_EXECUTED_LOCALLY`), obfuscated/split/encoded PHI, UTF-16, PHI in signal samples, re-identification risk.
> - `signal_sha256` compares raw bytes of non-annotation signals. A mismatch means the bytes were re-encoded, not that the physiological data was damaged. `mne_anonymize_export` re-encodes every signal by design (`export_raw` writes samples from floating-point data), so its `no` is expected.
> - Every number in the tables below was written by `audit/check_leaks.py` from outputs produced on this machine. Nothing in the tables was hand-entered.

## Headline findings (computed from `results/audit_results.json`)

{chr(10).join(f'{i}. {f}' for i, f in enumerate(findings(rows), 1))}

{matrix_table(rows)}

## Reproduce

```
make setup   # .venv from testkit/requirements.txt, fetch pinned sources, compile edf-anonymize
make audit   # generate 6 cases -> load gate (mne+edfio) -> run anonymizers -> scan -> this report
make check   # re-scan existing build/work outputs only (no anonymizer re-run)
```

## Pinned environment

| Item | Value |
|---|---|
| Generated (UTC) | {p['generated_utc']} |
| Python / platform | {p['python']} / {p['platform']} |
| mne / edfio / mne-bids | {p['packages']['mne']} / {p['packages']['edfio']} / {p['packages']['mne-bids']} (full freeze: `{p['requirements_txt']}`) |
| Prerau `EDF_deidentify_toolbox` | {p['prerau_repo']} @ `{p['prerau_commit']}` ({p['prerau_commit_date']}) |
| PhysioNet `edf-anonymize.c` 1.0.0 | {p['physionet_url']} sha256 `{p['physionet_c_sha256']}` |
| Compiler | {p['compiler']} (`{p['compile_cmd']}`) |
| `.venv-tools`: Python, pyedflib, spaCy, presidio-analyzer, en_core_web_sm, lunapi | {p['tools_venv']} (full freeze: `{p['tools_requirements_txt']}`) |
| `clean_eeg` | {p['clean_eeg_repo']} @ `{p['clean_eeg_commit']}` ({p['clean_eeg_commit_date']}) |

## Test corpus (`testkit/gen_audit_cases.py`, stdlib only)

Groups: (a) main-header patient/recording subfields, (b) signal-header transducer/prefiltering/reserved, (c) TAL free text next to clinical tags, (d) extra annotations inside Record 0's timekeeping TAL. Every file also carries `Sleep stage W`, `Seizure`, `Photic 10Hz`.

| File | Format | Bytes | Groups | Canaries | sha256 |
|---|---|---|---|---|---|
{corpus}

### Pre-anonymization load gate (`testkit/verify_cases.py`; mne {pre['mne']}, edfio {pre['edfio']})

| File | Format | mne | edfio | Warnings (verbatim) |
|---|---|---|---|---|
{gate}

## Verified leak table

Rows marked `{CONTROL}` scan the untouched inputs; they show the scanner detects every canary. Tag columns: `yes` =
present in the output file, `sidecar` = only in an EDF/BDF sidecar the tool wrote, `no` = absent.

{table_rows(rows)}

### Leaks by canary location (all cases pooled)

{group_matrix(rows, tools)}

### Additional observed facts (derived from outputs)

{chr(10).join('- ' + o for o in observations(rows)) or '- none'}

## Source evidence (lines read from the pinned files at report time)

{chr(10).join(cite_block(*c) for c in CITES)}

## Appendix: real PhysioNet header dates (first 256 bytes via HTTP Range, parsed by `audit/real_headers.py`)

Not an anonymizer finding. This checks how the EDF two-digit-year rule (`yy` 85–99 → 1985–1999, `yy` 00–84 →
2000–2084) reads real headers. The CHB-MIT project page states that dates in its .edf files were replaced by
surrogate dates (https://physionet.org/content/chbmit/1.0.0/, Methods), so its `76` → 2076 is a property of the
surrogate, not of any recording.

| File | startdate | yy | Year per EDF rule | format ok / valid date | reserved | EDF+ `Startdate` subfield | Startdate year == yy year |
|---|---|---|---|---|---|---|---|
{real}
"""
    path.write_text(md)


def main():
    cases_dir, work, results = (Path(a).resolve() for a in sys.argv[1:4])
    mne.set_log_level("WARNING")
    manifest = json.loads((cases_dir / "manifest.json").read_text())
    MANIFEST.update(manifest)
    runs = json.loads((work / "run_record.json").read_text())
    rows = []
    for case in manifest["cases"]:
        rows.append(evaluate(CONTROL, case, dict(status="RAN", primary_output=str(cases_dir / case["file"]),
                                                 out_dir=str(cases_dir)), cases_dir))
    for run in runs:
        case = next(c for c in manifest["cases"] if c["case"] == run["case"])
        rows.append(evaluate(run["tool"], case, run, cases_dir))
    res = dict(provenance=provenance(), manifest=manifest,
               precheck=json.loads((results / "precheck_load.json").read_text()),
               real_headers=json.loads((results / "real_headers.json").read_text()), rows=rows)
    (results / "audit_results.json").write_text(json.dumps(res, indent=2))
    write_report(res, results / "LEAK_AUDIT_REPORT.md")
    readme = ROOT / "README.md"
    begin, end = "<!-- BEGIN GENERATED: audit/check_leaks.py -->", "<!-- END GENERATED -->"
    if readme.exists() and begin in readme.read_text():
        t = readme.read_text()
        head, rest = t.split(begin, 1)
        readme.write_text(head + begin + "\n" + readme_block(res) + "\n" + end + rest.split(end, 1)[1])
    hdr = ("TOOL", "CASE", "FMT", "LEAKED", "LEAK LOCATIONS", "SLEEP_W", "SEIZURE", "SIG_SHA=", "LOADS mne/edfio")
    tab = [hdr] + compact_rows(rows)
    widths = [max(len(str(r[i])) for r in tab) for i in range(len(hdr))]
    for r in tab:
        print("  ".join(str(v).ljust(w) for v, w in zip(r, widths)))


if __name__ == "__main__":
    main()
