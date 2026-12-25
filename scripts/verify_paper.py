"""Check paper/main.tex and paper/main.pdf against the committed result files. Exit 0 = consistent, 1 = not.

Every sentence, table row and plot coordinate with a number is rebuilt here from results/*.json (or from the code
or manifest that defines it) and must appear in the source and in the text extracted from the PDF. Any digit in the
source that is not part of one of those strings, or of a short list of fixed terms such as byte ranges, is an error.
So a changed number, and a new number nobody traced, both fail.

Also checked: banned claims, OpenNeuro dataset IDs, unresolved references, the MD5 of main.tex stamped into the PDF
(the PDF was built from exactly this source), the scans.tsv row in README.md, and the correction above the
withdrawn scans.tsv line in docs/openneuro_disclosure_draft.md.

Usage: python scripts/verify_paper.py [--tex FILE] [--pdf FILE]     (needs pypdf: pip install -e ".[test]")
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Matched against squashed, lower-cased text (no whitespace, dashes, braces or '&').
BANNED = {
    "false scans.tsv zero": r"(?<!\d)0(?:/|of)154(?!\d)",
    "HIPAA claim": r"hipaa",
    "compliance claim": r"compliant|compliance",
    "certification claim": r"certif(?:ied|ication)",
    "guarantee claim": r"guarantee",
    "tabular-is-cleaner claim": r"cleanerthan|uniformlyscrubbed|nearuniversal|crosslayer(?:scrubbing)?gap",
}
WORDS = {5: "five", 6: "six", 7: "seven"}


def load(rel: str):
    return json.loads((ROOT / rel).read_text())


def pct(n: int, d: int) -> str:
    return f"{100 * n / d:.1f}%"


def grab(rel: str, pattern: str) -> str:
    m = re.search(pattern, (ROOT / rel).read_text())
    if not m:
        raise SystemExit(f"{rel}: pattern not found: {pattern}")
    return m.group(1)


def squash(s: str) -> str:
    """Drop what differs between LaTeX source and extracted PDF text: spaces, dashes, ligatures, table '&'."""
    return re.sub(r"[\s\-\u00ad\u2010-\u2015\u2212&]", "", unicodedata.normalize("NFKC", s))


def plain(tex: str) -> str:
    """LaTeX source from the title to the bibliography, without markup."""
    s = tex[tex.index(r"\title{"):tex.index(r"\begin{thebibliography}")]
    s = re.sub(r"(?<!\\)%.*", "", s)
    s = re.sub(r"\\(?:label|ref|cite)\{[^}]*\}", "", s)
    s = s.replace(r"\\", " ").replace("~", " ").replace("$", "")
    s = re.sub(r"\\([%_&#])", r"\1", s)
    s = re.sub(r"\\[a-zA-Z]+\*?", "", s)
    return re.sub(r"[{}]", "", s)


def claims() -> list[str]:
    """Every numeric statement in the paper, rebuilt from the committed data."""
    c = load("results/openneuro_census_summary.json")
    e, v, s, ds = c["edf_bdf_binary_headers"], c["brainvision_vmrk"], c["bids_scans_tsv"], c["datasets"]
    top, fl, fmt = e["dataset_level_at_least_one_file"], e["file_level"], ds["format_presence"]
    pat, rec = fl["patient_bytes_8_87"], fl["recording_bytes_88_167"]
    uniq, eeg, ieeg = ds["unique_total"], ds["by_modality"]["eeg"], ds["by_modality"]["ieeg"]
    n_edf, n_bv, files, vmrk = (e["datasets_with_edf_bdf"], v["datasets_with_brainvision"], e["files_scanned"],
                                v["vmrk_files_scanned"])
    rec_date, rec_other = rec["edfplus_recording_startdate_present"], rec["non_placeholder_provenance"]
    date, recd, patd, dob, bv = (top["plausible_unmasked_date"], top["non_placeholder_recording"],
                                 top["non_placeholder_patient"], top["edfplus_birthdate_present"],
                                 v["datasets_with_embedded_timestamp"])
    per_ds = c["parameters"]["files_per_dataset"]
    fetched, listed = sum(s.values()), fmt["has_scans_tsv"]
    no_match, no_col, empty = s["acq_time_na_or_masked"], s["no_acq_time_column"], s["empty_or_header_only"]
    census = "scripts/openneuro_census.py"
    rows_checked = int(grab(census, r"lines\[1:(\d+)\]")) - 1
    grab(census, r'scans_keys\[(0)\]')  # only the first scans.tsv is read
    grab(census, r'(bytes=0-255)"')
    grab(census, r'(bytes=0-8191)"')

    def of(n, d):
        return f"{n} of {d} ({pct(n, d)})"

    def row(label, a, b, x, y):
        return f"{label} {a} / {b} ({pct(a, b)}) {x} / {y} ({pct(x, y)})"

    out = [
        f"Privacy Census of {uniq} Public Electrophysiology Datasets",
        f"zero-retention census of all {uniq} public EEG (n={eeg}) and iEEG (n={ieeg}) datasets",
        f"Among datasets with EDF/BDF files, {of(date, n_edf)} had at least one sampled file with a plausible "
        f"unmasked recording date in bytes 168-175, {of(recd, n_edf)} a non-placeholder recording field in bytes "
        f"88-167, {of(patd, n_edf)} a non-placeholder patient field in bytes 8-87, and {of(dob, n_edf)} an EDF+ "
        "DD-MMM-YYYY birthdate pattern",
        f"Among datasets with BrainVision files, {of(bv, n_bv)} had an embedded 14-digit New Segment timestamp",
        f"audit covering all {uniq} public EEG and iEEG datasets",
        f"listed EEG (n={eeg}) and iEEG (n={ieeg}) datasets: N={uniq} unique datasets, {eeg + ieeg - uniq} of them "
        f"tagged under both modalities, with {ds['list_errors']} listing errors",
        f"results file is dated {c['census_timestamp_utc'][:19]}Z",
        f"up to {per_ds} EDF/BDF files (bytes=0-255) and up to {per_ds} BrainVision .vmrk files (bytes=0-8191)",
        "only the first file per dataset was read (bytes=0-8191), and only its first "
        f"{rows_checked} data rows were checked",
        f"There were {e['fetch_errors']} fetch errors across all three file types",
        f"Of the {uniq} datasets, {fmt['eeglab_set']} ({pct(fmt['eeglab_set'], uniq)}) list EEGLAB .set files, "
        f"{n_bv} ({pct(n_bv, uniq)}) BrainVision files and {n_edf} ({pct(n_edf, uniq)}) EDF/BDF files",
        f"patterns found in {files} EDF/BDF headers and {vmrk} .vmrk files",
        row("EDF/BDF plausible unmasked date (168-175)", date, n_edf,
            fl["startdate_bytes_168_175"]["plausible_unmasked_date"], files),
        row("EDF/BDF non-placeholder recording (88-167)", recd, n_edf, rec_date + rec_other, files),
        row("EDF/BDF non-placeholder patient (8-87)", patd, n_edf,
            pat["edfplus_birthdate_present"] + pat["non_placeholder_patient_string"], files),
        row("EDF+ DD-MMM-YYYY birthdate pattern", dob, n_edf, pat["edfplus_birthdate_present"], files),
        row("BrainVision .vmrk embedded timestamp", bv, n_bv, v["files_with_embedded_timestamp"], vmrk),
        f"{v['files_with_comment_marker']} / {vmrk} ({pct(v['files_with_comment_marker'], vmrk)})",
        f"out of {n_edf} datasets with EDF/BDF files; the .vmrk bar is out of {n_bv} datasets with BrainVision files",
        f"most common pattern, in {of(date, n_edf).replace(' (', ' datasets (')}",
        f"Of the {rec_date + rec_other} files with a non-placeholder recording field, {rec_date} were flagged for an "
        f"EDF+ Startdate date in that field and {rec_other} for other text",
        f"The {no_match} datasets with an acq_time column and no match may therefore hold masked values or real dates",
        f"List at least one *_scans.tsv {listed}",
        f"Fetch failed {listed - fetched}",
        f"Fetched and checked {fetched}",
        f"acq_time column, no match (masked or real) {no_match} / {fetched}",
        f"No acq_time column {no_col} / {fetched}",
        f"Empty or header only {empty} / {fetched}",
        f"At most {per_ds} files per binary or marker format",
        f"The {fmt['eeglab_set']} EEGLAB datasets were counted",
        f"{date} of {n_edf} EDF/BDF datasets ({pct(date, n_edf)}) and {bv} of {n_bv} BrainVision datasets "
        f"({pct(bv, n_bv)}) had at least one file",
    ]

    # Tool: scrub verification, parity corpus, real headers, benchmarks
    sc = load("results/scrub_verification.json")
    rows = sc["rows"]
    n = len(rows)
    if sc["failures"] or not all(all(r["checks"].values()) for r in rows):
        raise SystemExit("results/scrub_verification.json records a failure")
    same = sum(r["signal_sha256_in"] == r["signal_sha256_out"] and r["sample_bytes_identical"] for r in rows)
    loaded = sum(set(r["loads"].values()) == {"PASS"} for r in rows)
    bdf = [r for r in rows if r["format"].startswith("BDF")]
    if [bytes.fromhex(r["version_field_after"]) for r in bdf] != [b"\xffBIOSEMI"]:
        raise SystemExit("scrub_verification.json: BDF version field changed")
    gap_case = next(x for x in load("results/audit_results.json")["manifest"]["cases"] if x["format"] == "EDF+D")
    steps = [b - a for a, b in zip(gap_case["record_onsets"], gap_case["record_onsets"][1:])]
    n_checks = len(re.findall(r'"', grab("src/edf_privacy_audit/scrub.py", r"\nCHECKS = \(([^)]*)\)"))) // 2
    out += [
        f"writes scrubbed copies only after {WORDS[n_checks]} checks pass",
        f"It writes the output only if {WORDS[n_checks]} checks pass",
        f"We ran it on {n} synthetic files holding {sc['canaries_total']} planted marker strings",
        f"{sc['canaries_found_after_scrub']} of {sc['canaries_total']} markers remained, and signal bytes were "
        f"identical in {same} of {n} files",
        f"a 24-bit {bdf[0]['format']} file, whose 0xFF BIOSEMI version field was unchanged, and an EDF+D file with a "
        f"{max(steps) - min(steps):g} s gap between records",
        f"All {loaded} outputs loaded in edfio {sc['readers']['edfio']} and mne {sc['readers']['mne']}, and edfio "
        f"read the {len(sc['keep_vocab'])} allowlisted annotations",
    ]
    m, spec = load("testkit/parity/corpus_manifest.json"), load("testkit/parity/spec.json")
    out.append(f"against {len(spec['cases'])} hand-written expected results over {len(m['named'])} named files, and "
               f"against each other on {len(m['mutants'])} mutated files generated with seed {m['seed']}")
    h = load("results/real_headers.json")
    valid = sum(x["startdate_format_ok"] and x["startdate_valid_calendar_date"] for x in h)
    match = sum(bool(x.get("Startdate_year_matches_startdate_yy")) for x in h)
    if match != sum("recording_Startdate_subfield" in x for x in h):
        raise SystemExit("real_headers.json: a Startdate year disagrees")
    future = [x["year_per_edf_rule"] for x in h if x["year_per_edf_rule"] > int(c["census_timestamp_utc"][:4])]
    out += [
        f"the first {h[0]['bytes_read']} bytes of {len(h)} public PhysioNet EDF files",
        f"Bytes 168-175 held a valid dd.mm.yy date in {valid} of {len(h)}, and in the {match} files with a Startdate "
        "subfield its year agreed",
        *[f"One date resolves to the year {y}" for y in future],
    ]
    b = load("results/benchmarks.json")
    big, mach = b["files"]["sparse_4GiB.edf"], b["machine"]
    out += [
        f"The 4 GiB input is a synthetic EDF+C file of {big['bytes']:,} bytes and {big['records']:,} records",
        f"Each row is one run on a {mach['cpu_count']}-CPU Linux cloud container (Intel Xeon, "
        f"{re.search(r'[0-9.]+GHz', mach['cpu']).group()}; Python {mach['python']}, Node {mach['node'].lstrip('v')})",
    ]
    names = {"python scan": "scan (Python)", "python databom": "databom (Python)",
             "python scrub (+6-check verify)": "scrub with six checks (Python)",
             "web engine scan (Node)": "Web engine scan (Node)",
             "web engine scan + file/signal SHA-256 (Node)": "Web engine scan and SHA-256 (Node)"}
    for r in b["runs"]:
        size = re.search(r"_(\d+GiB)", r["file"]).group(1)
        out.append(f"{names[r['name']]} {size} {r['wall_s']:.2f} {r['peak_rss_mib']:.1f}")
    version = grab("pyproject.toml", r'\nversion = "([^"]+)"')
    if b["tool_version"] != version or sc["tool"].split()[-1] != version:
        raise SystemExit("results were not produced by the current version")
    out += [f"(manuscript for v{version})", f"describe edf-privacy-audit v{version}",
            f"edf-privacy-audit v{version}, which scans local files", f"Tool: v{version}",
            f"Benchmarks of v{version}"]
    sent = grab("README.md", r"sent privately to the OpenNeuro Helpdesk on (\d{4}-\d{2}-\d{2})")
    out.append(f"sent privately to the OpenNeuro Helpdesk on {sent}")
    return out


def plot_points() -> list[str]:
    c = load("results/openneuro_census_summary.json")
    t, v = c["edf_bdf_binary_headers"]["dataset_level_at_least_one_file"], c["brainvision_vmrk"]
    n = c["edf_bdf_binary_headers"]["datasets_with_edf_bdf"]
    pts = [("EDF Birthdate", t["edfplus_birthdate_present"], n),
           ("BV Timestamp", v["datasets_with_embedded_timestamp"], v["datasets_with_brainvision"]),
           ("EDF Patient", t["non_placeholder_patient"], n), ("EDF Recording", t["non_placeholder_recording"], n),
           ("EDF Date", t["plausible_unmasked_date"], n)]
    return [f"({pct(a, d)[:-1]},{name})" for name, a, d in pts]


# Digits that are not results: identifiers, format definitions, layout options.
FIXED = [
    "ORCID: https://orcid.org/0009-0008-3604-75790009-0008-3604-7579", "December 2026", "CycloneDX 1.7",
    "bom-1.7.schema.json", "fixed 256-byte ASCII header", "Bytes 8-87 (80 bytes)", "Bytes 88-167 (80 bytes)",
    "Bytes 168-175 (8 bytes)", "public S3 bucket", "census-v1", "epa-2.1", "SHA-256", "beyond the first 256 bytes",
    "EDF patient (8-87)", "EDF recording (88-167)", "EDF date (168-175)", "Correction to v2.0.0",
    "The v2.0.0 manuscript presented",
    "width=6.8cm", "height=4.7cm", "bar width=8pt", "xmin=0", "xmax=105", "precision=1", "limits=0.14", "gray!30",
]


def banned(text: str) -> list[str]:
    sq = squash(text).lower()
    errs = [f"banned: {name}: {m.group()!r}" for name, rx in BANNED.items() for m in re.finditer(rx, sq)]
    # Join wrapped lines but keep spaces, so "...ds" next to axis labels "0 20 40" is not read as an ID.
    ids = re.findall(r"ds\d{6}", re.sub(r"-?\n", "", text), re.I)
    return errs + [f"banned: OpenNeuro dataset ID: {i!r}" for i in ids]


def check_tex(tex: str) -> list[str]:
    errs = banned(plain(tex)) + [e for e in banned(tex) if e not in banned(plain(tex))]  # comments too
    rest = squash(plain(tex))
    for want in sorted(claims() + plot_points(), key=lambda x: -len(squash(x))):
        if squash(want) not in rest:
            errs.append(f"not in main.tex: {want}")
        rest = rest.replace(squash(want), "\n")
    for f in sorted(FIXED, key=len, reverse=True):
        rest = rest.replace(squash(f), "\n")
    errs += [f"untraced number in main.tex: ...{m.group()}..." for m in re.finditer(r".{0,40}\d[\d.,/%]*.{0,20}", rest)]
    return errs


def check_pdf_text(text: str) -> list[str]:
    sq = squash(text)
    errs = [e + " (PDF)" for e in banned(text)]
    errs += [f"not in main.pdf: {w}" for w in claims() if squash(w) not in sq]
    values = [p[1:].split(",")[0] + "%" for p in plot_points()]
    if squash("".join(values)) not in sq:
        errs.append(f"figure labels in main.pdf are not {values}")
    if "??" in text:
        errs.append("unresolved reference (??) in main.pdf")
    return errs


def pdf_text(path: Path) -> tuple[str, str]:
    """(text without page numbers, keywords)"""
    import pypdf

    logging.getLogger("pypdf").setLevel(logging.CRITICAL)
    r = pypdf.PdfReader(path)
    pages = [re.sub(rf"\n{i}\s*$", "\n", p.extract_text()) for i, p in enumerate(r.pages, 1)]
    return "\n".join(pages), str((r.metadata or {}).get("/Keywords", ""))


def check_readme(text: str) -> list[str]:
    s = load("results/openneuro_census_summary.json")["bids_scans_tsv"]
    n = sum(s.values())
    row = (f"{s['acq_time_na_or_masked']} / {s['no_acq_time_column']} / {s['empty_or_header_only']} of {n}")
    errs = [] if row in text else [f"not in README.md: {row}"]
    return errs + (["README.md: false scans.tsv zero"] if re.search(r"(?<!\d)0\s*(?:/|of)\s*154", text) else [])


def check_disclosure(text: str) -> list[str]:
    """The note sent to OpenNeuro keeps its withdrawn scans.tsv zero only below the dated correction."""
    zero = re.search(r"(?<!\d)0\s*(?:/|of)\s*154", text)
    banner = text.find("**Correction, 2026-12-25.**")
    if zero and not 0 <= banner < zero.start():
        return ["docs/openneuro_disclosure_draft.md: scans.tsv zero without the correction above it"]
    return []


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tex", type=Path, default=ROOT / "paper" / "main.tex")
    ap.add_argument("--pdf", type=Path, default=ROOT / "paper" / "main.pdf")
    a = ap.parse_args()
    text, stamp = pdf_text(a.pdf)
    errs = check_tex(a.tex.read_text()) + check_pdf_text(text) + check_readme((ROOT / "README.md").read_text())
    errs += check_disclosure((ROOT / "docs" / "openneuro_disclosure_draft.md").read_text())
    if hashlib.md5(a.tex.read_bytes()).hexdigest() not in stamp.lower():
        errs.append("main.pdf was not built from this main.tex (MD5 stamp differs)")
    for e in errs:
        print("FAIL", e)
    if not errs:
        print(f"OK: {len(claims())} statements and {len(plot_points())} plot values match the committed data in "
              "main.tex and main.pdf")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
