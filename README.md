# EDF privacy-leak audit

**In plain English:** EEG files in the EDF/EDF+/BDF format can hold names, birthdates and clinical notes in
several places besides the main header: signal headers and annotation text. This repository plants unique marker
strings ("canaries") in each of those places in 6 synthetic files. It then runs 7 open-source anonymization
tools on them with default settings and checks, byte by byte, which markers survive. It also ships
`edf-privacy-audit`, a zero-dependency scanner for your own files.

**Verified synthetic result** (from the CI-checked [Results](#results) below):

- Annotation canaries leaked in **24 of 26** executed runs across 8 tool configurations of 7 tools.
- `mne-bids` copied annotation text into a plain-text `*_events.tsv` sidecar in 4 of 4 runs.
- The Prerau Python `edf_deidentify` corrupts BDF+C input: it drops the BDF version marker and writes 24-bit data
  under a 16-bit `.edf` header.

Findings were reported upstream; see [Upstream activity](#upstream-activity).

<details>
<summary><b>Non-claims and scope limitations</b> (leak tests use synthetic data only; the OpenNeuro census reads public headers with zero retention)</summary>

- **Leak tests use synthetic data only.** Inputs are 6 small files built by a stdlib-only generator. No leak-test
  result describes any real patient, dataset, institution or deployment.
- **The v2.0.0 OpenNeuro census reads public headers with zero retention.** It range-reads only the first bytes of
  public OpenNeuro files, classifies them in memory and stores aggregate counts only: no dataset IDs, file names or
  raw header text. Its counts measure unmasked patterns (BIDS allows date shifting and synthetic placeholders),
  not confirmed PHI.
- **"Leaked" is a byte-level fact only.** It means a planted `ZQ`+10-char canary was found in a tool's output
  (case-insensitive; ASCII, UTF-8 and Latin-1 decodes). It is not a claim that a tool is misdocumented.
  Several tools state their header-only scope in their own source (quoted in the report).
- **Default settings, pinned versions, checked in CI.** CI (`.github/workflows/audit.yml`) re-runs `make audit` on
  ubuntu-latest and macos-latest with CPython 3.12 and fails unless every per-run result matches the committed
  `results/audit_results.json`. `clean_eeg` needs a subject name and headless flags to run at all; its two
  configurations are listed under [Method](#method). Not tested: other non-default options, other versions, GUI or
  binary builds, the Prerau MATLAB function (`NOT_EXECUTED_LOCALLY`: no MATLAB or Octave), PHI that is encoded,
  split or in UTF-16, PHI inside signal samples, and re-identification risk.
- **`signal_sha256` compares raw bytes, not physiology.** It covers non-annotation sample bytes only. A
  mismatch means re-encoding, not proof of damage. `mne_anonymize_export` re-encodes every signal by design
  (`export_raw` writes samples from floating-point data), so its `no` is expected.
- **No hand-entered results.** Every count in [Results](#results) is written by `audit/check_leaks.py` from outputs
  produced on the run, then re-derived by `audit/verify_report.py`. `make audit` fails on any mismatch.

</details>

## Scan your own files

```sh
pip install edf-privacy-audit
edf-privacy-audit scan data/ --strict --redact          # add --json for machine-readable output
```

```
[4 FINDING(S)] data/sub-01_eeg.edf (EDF+, 2 signals, 1 records; 120 annotation bytes scanned)
  - [HIGH] main_header.patient (PATIENT_ID_NOT_SCRUBBED): Local patient identification field contains non-placeholder tokens. | sample='<redacted>'
  - [HIGH] main_header.recording (RECORDING_ID_NOT_SCRUBBED): Recording Startdate subfield contains a real date or un-scrubbed tokens. | sample='<redacted>'
  - [HIGH] main_header.startdate (REAL_STARTDATE): Header startdate is not a standard anonymized sentinel (valid calendar date). | sample='<redacted>'
  - [HIGH] tal_annotations (NON_EMPTY_TAL_ANNOTATIONS): Found 1 non-empty annotation(s) (1 unique) in EDF/BDF Annotations channel; inspect for clinical free-text PHI. | sample='<redacted>'
[CLEAN] data/sub-02_eeg.edf (EDF+, 2 signals, 1 records; 120 annotation bytes scanned)
```

Without `--redact`, each finding's `sample` shows the raw text that triggered it, which may itself be PHI. Keep
`--redact` on in shared CI logs.

| Exit code | Meaning |
|---|---|
| `0` | Scan finished: no findings, or findings without `--strict` |
| `1` | `--strict` and at least one finding (privacy or integrity) |
| `2` | No `.edf`/`.bdf` file found, or a file could not be read or parsed |

### Scrub a file (v2.1.0)

```sh
edf-privacy-audit scrub data/sub-01_eeg.edf -o data/sub-01_eeg_scrubbed.edf --databom data/sub-01.cdx.json
```

```
[SCRUBBED] data/sub-01_eeg.edf -> data/sub-01_eeg_scrubbed.edf
  verified 6/6: size, geometry, signal_sha256, timekeeping_onsets, kept_annotations, rescan_clean
  signal_sha256 in = out = de47c9b27eb8d300dbb5f2c353e632c393262cf06340c4fa7f1b40c4cbd36f90
  timekeeping onsets preserved: 1; descriptions removed: 1; allowlisted descriptions kept: 0
  re-scan: 0 findings outside the allowlist (0 vocab entries)
  output sha256: f3a0e788edbf25b3a78bf832f38f85c448a5619fd501e9f9f4b8162ad812ae23
  DataBOM: data/sub-01.cdx.json
```

`scrub` never edits in place. It rewrites the patient, recording, startdate and reserved fields, sets starttime to
`00.00.00` (keep it with `--keep-time`; `scan` does not flag starttime on its own, so this is defence in depth),
blanks every signal's `transducer`, `prefiltering` and per-signal `reserved` field, and removes every annotation
description except the exact strings listed in `--keep-vocab FILE` (empty by default). It never changes the
version field (a BDF `0xFF BIOSEMI` marker stays), header size, record count or duration, signal labels and
ranges, any sample byte, or any record's timekeeping onset, so EDF+D gaps survive. The output is written to a
temporary file and renamed only if all six checks pass: same size, same geometry, same `signal_sha256` (SHA-256
of every non-annotation sample byte), same timekeeping onsets, the same allowlisted annotations at the same
onsets, and a clean re-scan. Files with an integrity finding (see below) are refused and nothing is written.
Exit codes: `0` scrubbed and verified, `1` refused, `2` unreadable input or the output already exists.

Python API:
[`docs/api.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/docs/api.md).

## v2.1.0: streaming engine, scrubber, browser workbench

- **Streaming scan.** `scan` reads the main header, the signal headers and only the annotation bytes of each data
  record. On a sparse 4 GiB EDF+C (130,593 records) it took 1.0 s, and `scan_file` allocated at most 3.1 MiB on
  top of the interpreter; numbers and machine are in
  [`results/benchmarks.json`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/results/benchmarks.json)
  (`python3 -I scripts/benchmark.py` re-measures them).
- **Fail-closed geometry.** A version field other than `0` + 7 spaces or `0xFF BIOSEMI`, a header size that is
  not 256 × (ns + 1), a record count that does not match the file length, `n_records = -1`, malformed TALs and
  missing or decreasing EDF+ timekeeping now produce integrity findings, and the file's status is `incomplete`.
  In v2.0.2 three such files (trailing partial record, under-declared record count, fake `0xFF` version) hid
  annotation text and still scanned clean.
- **One ruleset (`epa-2.1`) for `scan`, `databom` and `scrub`**, mirrored in the browser engine. `databom` now
  covers signal headers and every annotation span, can take `--keep-vocab`, and can replace file paths with a
  hash prefix (`--redact-paths`). The OpenNeuro census keeps its own frozen classifier (`census-v1`), so its
  published numbers do not change.
- **Zero-upload web workbench** (`web/`): drop a file or a BIDS folder, inspect the flagged byte ranges in a hex
  view, scrub files up to 128 MiB in the tab with the same six checks, and download the scrubbed file, a
  CycloneDX 1.7 DataBOM and a Markdown report. The built page carries `Content-Security-Policy:
  connect-src 'none'`. `.github/workflows/pages.yml` deploys it to GitHub Pages once Pages is set to
  "GitHub Actions" in the repository settings.
- **Cross-engine parity.** `testkit/parity/spec.json` holds hand-written expected results for 28 named cases;
  `testkit/gen_parity_corpus.py` builds them plus 200 seeded mutants. pytest checks the Python engine against
  the spec; Vitest (`cd web && npm run verify`) checks the TypeScript engine against the spec and against the
  Python output byte for byte. `make scrub-check` scrubs c1-c6 and re-checks the outputs with the canary search
  from `audit/check_leaks.py`, edfio and mne
  ([`results/scrub_verification.json`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/results/scrub_verification.json)).

## Reproduce

Requires CPython, `make`, `cc`, `git`, `curl`. Two virtualenvs are built:

- `.venv` from `testkit/requirements.txt` (mne, edfio, mne-bids). Pins frozen on CPython 3.15.2; they also install
  on 3.12. Choose the interpreter with `PYTHON=`.
- `.venv-tools` from `testkit/requirements-tools.txt` (pyedflib, clean_eeg's dependencies). It is separate because
  clean_eeg's stack resolves an older numpy than `.venv`. pyedflib 0.1.42 ships wheels only up to CPython 3.12, so
  the default is `PYTHON_TOOLS=python3.12`; on 3.13, pip builds pyedflib 0.1.42 from source.

CI uses CPython 3.12 for both (`make audit PYTHON=python3.12 PYTHON_TOOLS=python3.12`). Network is needed once,
for `make setup`.

```sh
make audit          # setup -> generate 6 cases -> mne+edfio load gate -> run anonymizers -> scan -> report -> verify
make audit KEEP=1   # same, but keep anonymizer outputs in build/work for inspection
make check verify   # re-scan an existing build/work without re-running any anonymizer
make real-headers   # re-fetch the first 256 bytes of 3 PhysioNet EDFs and re-check `startdate`
make clean          # remove build/ and generated cases
```

`make setup` creates both virtualenvs. It clones the Prerau toolbox and `clean_eeg` at pinned commits,
downloads `edf-anonymize.c` and checks its SHA-256, then compiles it with `cc -std=gnu89`. Third-party code is
fetched, never vendored. What was read before running it:

- PhysioNet `edf-anonymize.c` and the Prerau Python function: in full.
- `pyedflib.highlevel.anonymize_edf`: the function body.
- `clean_eeg`: every module on the executed path, which is `clean_subject_eeg.py` (CLI and pipeline),
  `anonymize.py`, `modify_edf_inplace.py` (header update, TAL clearing, annotations sidecar),
  `split_discontinuous_edf.overwrite_edfD_to_edfC`, `load_eeg.load_edf`, `original_annotations.py`, `log.py` and
  `provenance.py`. Its transfer modules (rsync/scp) are never called in these runs: `--no-launch-review` answers the
  transfer prompt "no", and in this commit the transfer hand-off only prints a hint.

## Results

<!-- BEGIN GENERATED: audit/check_leaks.py -->
### Verified leak table (canaries leaked / planted)

| Tool (default settings) | c1 EDF+C | c2 EDF+C | c3 EDF+C | c4 EDF+D | c5 EDF+C | c6 BDF+C |
|---|---|---|---|---|---|---|
| INPUT_CONTROL (no anonymizer) | 6/6 | 5/5 | 2/2 | 2/2 | 2/2 | 15/15 |
| physionet_edf-anonymize | 0/6 | 5/5 | 2/2 | 2/2 | 2/2 | 9/15 |
| prerau_EDFdeidentify_py | 0/6 | 5/5 | 2/2 | 2/2 | 2/2 | 9/15 |
| edfio_anonymize | 0/6 | 5/5 | 2/2 | 2/2 | 2/2 | 9/15 |
| mne_anonymize_export | 0/6 | 0/5 | 2/2 | 2/2 | 2/2 | 4/15 |
| mne-bids_write_raw_bids | 0/6 | 5/5 | 2/2 | 2/2 | 2/2 | 9/15 |
| pyedflib_anonymize_edf | 4/6 | 2/5 | 2/2 | ERROR | 2/2 | 10/15 |
| clean_eeg_name_contract | 4/6 | 4/5 | 0/2 | ERROR | 0/2 | ERROR |
| clean_eeg_free_text | QUARANTINED | 5/5 | QUARANTINED | ERROR | 2/2 | ERROR |
| prerau_EDF_deidentify_m | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY |

`Sleep stage W` and `Seizure` kept in all 41 completed runs (in the output file, or in the annotations sidecar
`clean_eeg` writes): yes. `ERROR` = the tool stopped with an error; `QUARANTINED` = it exited 0 but moved
its output to `quarantine/`. Per-run locations, signal hashes, reload status and side effects:
[`results/LEAK_AUDIT_REPORT.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/results/LEAK_AUDIT_REPORT.md).

### Key empirical findings

1. **Annotation text survives every executed tool configuration except `clean_eeg_name_contract`.** TAL/Record-0 canaries leaked in **24/26** executed runs (8 tool configurations; cases c3, c4, c5, c6; 60/64 canaries): TAL free text 17/18 runs (cases c3, c4, c6), Record-0 timekeeping-TAL extras 13/14 runs (cases c5, c6). For comparison, main-header canaries leaked in 3/13 runs (12/78 canaries); signal-header canaries leaked in 12/14 runs (53/70 canaries; removed by: mne_anonymize_export).
2. **`prerau_EDFdeidentify_py` corrupts BDF+C input.** On `c6_bdfC_all.bdf` the output version field becomes `'0       '` (0xFF`BIOSEMI` marker lost) and the file is written as `c6_bdfC_all_deidentified.edf`; bytes after the header are unchanged (identical: yes), so the header now mis-describes 24-bit data as 16-bit (layout consistent: no). mne: ERROR (Exception: Encountered invalid byte in at least one annotations channel. You might want to); edfio: PASS_WITH_WARNINGS (EDF header indicates 10 data records, but file contains 15 records. Updating header.). Canaries leaked: 9/15.
3. **`mne-bids` copies annotation PHI into a plain-text sidecar.** In 4/4 mne-bids runs on files with TAL/Record-0 canaries (cases c3, c4, c5, c6), `sub-01_task-audit_events.tsv` contains 10/10 TAL/Record-0 canaries, in addition to the TAL inside the .edf/.bdf.
4. **`mne` drops the EDF+D gap and the post-gap annotation.** For `c4_edfD_tal_gap.edf`, the input control loads in mne with `Omitted 1 annotation(s) that were outside data range.`; the exported file's reserved field is `EDF+C` and `Photic 10Hz` present: no. edfio reads the same input with `Photic 10Hz` visible: yes. The load-side behaviour is already reported upstream: mne-tools/mne-python#13429.
5. **`clean_eeg` removes annotation text it can match to the declared subject name and keeps other free text.** Default in-place mode. With every canary declared as a name part (first, middle, last), TAL/Record-0 canaries leaked 0/4 (cases c3, c5). With an unrelated name declared, they leaked 2/2 (cases c5), all of them in the `_annotations.edf` sidecar it writes. The main .edf kept no canaries in its TAL bytes in 6/6 completed runs. Across all 6 name-contract runs, `log.out` (written into the output directory) still contained 20/20 canaries passed as underscore-joined middle names (cases c1, c2, c6, including failed runs) and 0/12 passed as first or last name.
6. **`clean_eeg` failure paths leave side effects.** 2 run(s) exited 0 with the cleaned file moved to `quarantine/` (`clean_eeg_free_text` c1: Header field 'recording_additional' mismatch: original='ZQGIH5QDHV6U', rewrite='ZQGI'; `clean_eeg_free_text` c3: Annotation texts mismatch after rewrite). Planted canaries in files left outside `quarantine/`: c1: `c1_edfC_header_R1001N_01.01__00.00.00_annotations.edf` 2/6, `deidentify.json` 1/6, `log.out` 1/6; c3: `c3_edfC_tal_R1001N_01.01__00.00.00_annotations.edf` 2/2. On EDF+D input (c4) it failed to load the file after changing it in place (main_header.reserved); nothing was de-identified and the changed input stays in the directory.

### Pinned versions

| Component | Version |
|---|---|
| Python | 3.15.2 |
| mne / edfio / mne-bids | 1.13.2 / 0.4.18 / 0.20.0 (full freeze: `testkit/requirements.txt`) |
| Prerau `EDF_deidentify_toolbox` | `cc422fc4479beb233e9f9042e4d8de10f60def4e` |
| PhysioNet `edf-anonymize.c` 1.0.0 | sha256 `d2b0199ebb19f9a7d77454da09a7f5664bb7ee1e9299f504262c20a471330925` |
| Compiler | Apple clang version 21.0.0 (clang-2100.1.1.101) |
| `.venv-tools`: Python, pyedflib, spaCy, presidio-analyzer, en_core_web_sm, lunapi | 3.13.17 0.1.42 3.8.18 2.2.366 3.8.0 1.9.0 (full freeze: `testkit/requirements-tools.txt`) |
| `clean_eeg` | `a9557a2d4c644bed438e40514f26c2c9a34844a7` |

<!-- END GENERATED -->

Full per-run detail (byte offsets mapped to header fields or TAL records, signal hashes, reload status, tool
warnings, quoted source lines, real PhysioNet header dates):
[`results/LEAK_AUDIT_REPORT.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/results/LEAK_AUDIT_REPORT.md) and the machine-readable
[`results/audit_results.json`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/results/audit_results.json).

## Prior art and upstream status

Checked on GitHub on 2026-12-09. Earlier reports of the same behaviour, and related tools:

| Item | Status | Relation to this audit |
|---|---|---|
| [mne-python#13429](https://github.com/mne-tools/mne-python/issues/13429): `read_raw_edf` loads EDF+D as continuous | open since 2025-09-25 | Same root cause as finding 4 (load side). This audit adds the export side: output relabelled `EDF+C`, post-gap annotation dropped. |
| [mne-python#13583](https://github.com/mne-tools/mne-python/pull/13583): raise on EDF+D gaps | open PR, last activity 2026-01-29 | Proposed fix for #13429. |
| [edfio#72](https://github.com/the-siesta-group/edfio/issues/72) | closed | Maintainer states `Edf.anonymize()` does not delete annotations, consistent with the edfio rows above. |
| [pyedflib#131](https://github.com/holgern/pyedflib/issues/131): de-identify more fields in `highlevel.anonymize_edf()` | open since 2021-06-19 | Now in this audit (row `pyedflib_anonymize_edf`, default `to_remove`). |
| [Riley16/clean_eeg](https://github.com/Riley16/clean_eeg) (Penn Computational Memory Lab) | active, last push 2026-09-01 | De-identifies EDF headers and, optionally, annotations (name, regex and pronoun matching). Its README notes that technicians sometimes type patient names into annotations. Now in this audit (rows `clean_eeg_*`, findings 5 and 6). |
| mne-bids: annotation text in `*_events.tsv` when `anonymize=` is set | no existing issue found | Finding 3. |

## Method

| Case | Format | Canary locations |
|---|---|---|
| c1 | EDF+C | (a) main header: patient code, name, extra subfield; recording admin code, technician, extra subfield |
| c2 | EDF+C | (b) signal headers: `transducer`, `prefiltering`, per-signal `reserved` (including the annotation signal) |
| c3 | EDF+C | (c) TAL free text: a standalone note, plus text in the same TAL as `Seizure` |
| c4 | EDF+D | (c) as c3, in a discontinuous file with a real time gap between data records |
| c5 | EDF+C | (d) extra annotations inside Record 0's timekeeping TAL (`+0\x14\x14<extra>\x14`) |
| c6 | BDF+C | (a)+(b)+(c)+(d) together, 24-bit samples |

Every file also carries the clinical tags `Sleep stage W`, `Seizure` and `Photic 10Hz`. These test whether
anonymization keeps research-relevant annotations.

| Tool row | Invocation |
|---|---|
| `physionet_edf-anonymize` | `edf-anonymize <in> <out>` |
| `prerau_EDFdeidentify_py` | `edf_deidentify(path, save_dir=...)` (copy, not overwrite) |
| `edfio_anonymize` | `read_edf/read_bdf` → `Edf.anonymize()` → `write` |
| `mne_anonymize_export` | `read_raw_edf/bdf` → `Raw.anonymize()` → `mne.export.export_raw` |
| `mne-bids_write_raw_bids` | `write_raw_bids(..., anonymize=dict(daysback=<minimum>))` |
| `pyedflib_anonymize_edf` | `pyedflib.highlevel.anonymize_edf(in, new_file=out)` (default `to_remove`) |
| `clean_eeg_name_contract` | default in-place mode; every canary in the case is declared as the subject's name (first, underscore-joined middle names, last) |
| `clean_eeg_free_text` | default in-place mode; declared name `Jordan Doe`, which appears nowhere in the inputs |

Both `clean_eeg` rows run `python -m clean_eeg.clean_subject_eeg --input_path <dir> --subject_code R1001N
--first_name … --last_name … (--middle_name a_b_c | --no_middle_name) --skip_header_name_check
--approve-confirmations in-place --no-launch-review` on a copy of the case in its own directory. The last three flags
are its documented switches for running without a terminal. `--skip_header_name_check` skips a consistency
prompt; redaction still runs on every header field. `clean_eeg` also writes a raw, pre-redaction annotation dump to
a sibling directory (`<dir>_original_annotations/`), which its transfer step excludes by design. That dump is
scanned and reported separately, not counted as a leak. `ERROR` = the tool stopped with an error; `QUARANTINED` =
it exited 0 but moved the cleaned file to `quarantine/`. For both, the report lists what was left outside
`quarantine/` and whether the input file was changed.

1. **Generate** with `testkit/gen_audit_cases.py`: pure stdlib, deterministic, each file under 7 KB.
2. **Gate** with `testkit/verify_cases.py`: every file must load in both mne and edfio, and both readers must
   see every TAL canary plus `Sleep stage W` and `Seizure`. Reader warnings are recorded, not suppressed.
3. **Run** with `audit/run_audit.py`: each runnable anonymizer, default settings, on each file.
4. **Scan** with `audit/check_leaks.py`. It searches every output file, including sidecars, for every canary.
   It maps byte offsets to header fields or TAL records, checks the clinical tags, compares `signal_sha256`
   before and after, and reloads each output in mne and edfio. It also scans the untouched inputs as a
   control, which shows the scanner finds every canary.
5. **Verify** with `audit/verify_report.py`. It recounts every table cell from the raw per-canary records,
   and re-scans output bytes with a separate method while they still exist.

## Layout

```
Makefile                  single entry point (make audit)
.github/workflows/        audit.yml: make audit on ubuntu + macos, CPython 3.12, leak-matrix gate
testkit/                  gen_audit_cases.py (stdlib), verify_cases.py (load gate), requirements.txt and
                          requirements-tools.txt (pins for .venv and .venv-tools)
audit/                    run_audit.py, check_leaks.py, verify_report.py, real_headers.py
results/                  audit_results.json, LEAK_AUDIT_REPORT.md, precheck_load.json, real_headers.json
ext/, build/, .venv*/     fetched or built locally; git-ignored
```

## Third-party code

Fetched at setup time under its own licence and not redistributed here:

- PhysioNet `edf-anonymize` 1.0.0 (GPL-2.0-or-later, per its source header).
- Prerau Lab `EDF_deidentify_toolbox` (BSD-3-Clause, per its `LICENSE`).
- `clean_eeg` by Riley DeHaan, Computational Memory Lab, University of Pennsylvania (MIT, per its `LICENSE`).
- `pyedflib` 0.1.42 (BSD, per its package metadata), installed from PyPI into `.venv-tools`.

## Upstream activity

Findings from this audit reported or contributed upstream (as of 2026-12-25):

| Repository | Item | Type | Summary | Status |
| :--- | :--- | :--- | :--- | :--- |
| `the-siesta-group/edfio` | [#121](https://github.com/the-siesta-group/edfio/pull/121) | PR (Docs) | Document fields left unmodified by `Edf.anonymize` (annotations and signal header fields) | Merged (2026-12-14) |
| `mne-tools/mne-python` | [#14673](https://github.com/mne-tools/mne-python/pull/14673) | PR (Docs) | Clarify that `anonymize` / `anonymize_info` do not modify annotation descriptions | Merged (2026-12-17) |
| `mne-tools/mne-bids` | [#1745](https://github.com/mne-tools/mne-bids/issues/1745) | Issue | `write_raw_bids(anonymize=...)` retains annotation text in `*_events.tsv` and output EDF/BDF | Open (PR [#1766](https://github.com/mne-tools/mne-bids/pull/1766) submitted 2026-12-20) |
| `mne-tools/mne-python` | [#13429](https://github.com/mne-tools/mne-python/issues/13429) | Issue (Repro) | Minimal `EDF+D` acquisition-gap reproduction; tested by contributor against [#14659](https://github.com/mne-tools/mne-python/pull/14659) | Open |
| `preraulab/EDF_deidentify_toolbox` | [#5](https://github.com/preraulab/EDF_deidentify_toolbox/issues/5) | Issue | `edf_deidentify` corrupts BDF files (overwrites BDF version marker and saves as `.edf`) | Open |
| `Riley16/clean_eeg` | [#1](https://github.com/Riley16/clean_eeg/issues/1) | Issue | Log scrubbing misses underscore-joined `--middle_name` values due to `\b` word-boundary regex | Open |

Separately, [`mne-tools/mne-bids#1749`](https://github.com/mne-tools/mne-bids/pull/1749) (only resolve `.fif`
symlinks whose target keeps the `.fif` extension; not an audit finding) was merged on 2026-12-10.

## Responsible disclosure

- Tool findings come from synthetic files only and were reported to each maintainer as a public issue or PR (table
  above) after reading the relevant source.
- The OpenNeuro census uses zero-retention header reads only: HTTP Range requests for the first 256 bytes of
  EDF/BDF files and the first 8 KiB of `.vmrk` and `*_scans.tsv` files, at most 5 EDF/BDF and 5 `.vmrk` files and
  one `*_scans.tsv` per dataset.
  Classification happens in memory. Only aggregate counts are written; no dataset IDs, file names or raw header
  text. These aggregate, zero-retention findings were sent privately to the OpenNeuro Helpdesk on 2026-12-15
  (Ticket #13183); the note is in
  [`docs/openneuro_disclosure_draft.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/docs/openneuro_disclosure_draft.md).
  Its `*_scans.tsv` line is withdrawn; a correction was sent on the same ticket on 2026-12-25 and is dated at the
  top of that file.
- If this tool flags PHI in someone else's public dataset, do not post details in a public issue. Contact the
  dataset host privately. To report a vulnerability in this tool, see
  [`SECURITY.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/SECURITY.md).

## CycloneDX 1.7 DataBOM, GitHub Action and OpenNeuro census (since v2.0.0)

### Install & Emit a CycloneDX 1.7 DataBOM

```bash
pip install "edf-privacy-audit>=2.1.0"
edf-privacy-audit databom /path/to/bids_dataset -o databom.cdx.json --strict
```

The emitted JSON manifest is validated with **0 schema errors** against OWASP `bom-1.7.schema.json` and enforces strict zero-retention (synthetic PHI canaries fail CI with exit code `1` without leaking into the manifest).

### Drop-in GitHub Action Privacy Gate

```yaml
- name: Electrophysiology Binary Privacy Gate
  uses: MACVXACE/edf-privacy-audit@v2.1.0
  with:
    path: "."
    output: "databom.cdx.json"
    strict: "true"
```

### OpenNeuro census (aggregate, zero-retention): 560 EEG/iEEG datasets listed; 150 with EDF/BDF (731 files, 22 fetch errors), 161 with BrainVision (755 `.vmrk`), 154 `scans.tsv`

The 22 fetch errors are failed range requests across all three file types; failed files are not counted. 156
datasets list a `*_scans.tsv`; 154 were classified, and fetching the other 2 failed.

| Audit Surface | Datasets | Files |
| :--- | :---: | :---: |
| EDF/BDF plausible unmasked date (bytes 168–175) | 119 / 150 (79.3%) | 582 / 731 (79.6%) |
| EDF/BDF non-placeholder recording (bytes 88–167) | 112 / 150 (74.7%) | 545 / 731 (74.6%) |
| EDF/BDF non-placeholder patient (bytes 8–87) | 75 / 150 (50.0%) | 361 / 731 (49.4%) |
| EDF+ `DD-MMM-YYYY` birthdate pattern | 27 / 150 (18.0%) | 113 / 731 (15.5%) |
| BrainVision `.vmrk` embedded 14-digit timestamp | 75 / 161 (46.6%) | 371 / 755 (49.1%) |
| BrainVision `.vmrk` `Comment` marker | — | 85 / 755 (11.3%) |
| BIDS `*_scans.tsv` `acq_time`, not measured†: column but no match / no column / empty | 125 / 28 / 1 of 154 | — |

† The census-v1 check wraps its date pattern in `\b` word boundaries, so it cannot match the BIDS `acq_time` form
`2024-03-15T09:30:00` (`T` is a word character). The 125 datasets with a column and no match may hold masked values
or real dates. Only the first `*_scans.tsv` of each dataset, and its first 24 data rows, were read. Found on
2026-12-25 by the v2.1.0 parity spec and pinned in `tests/test_census_frozen.py`; `databom` (ruleset `epa-2.1`)
uses digit lookarounds instead.

Full aggregate JSON: [`results/openneuro_census_summary.json`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/results/openneuro_census_summary.json) · Empirical preprint draft: [`paper/main.tex`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/paper/main.tex)

## AI assistance

Claude (Anthropic) was used for code, tests and drafting documents in this repository. The audit design, the tools
and settings tested, and the decision to publish or withdraw each result are the author's. Every count in
[Results](#results) is written by `audit/check_leaks.py` from the run's outputs and re-derived in CI.

## Getting help

- Questions, bugs and feature requests: [open an issue](https://github.com/MACVXACE/edf-privacy-audit/issues).
- Security issues, or PHI found with this tool: see [`SECURITY.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/SECURITY.md); do not post it publicly.
- Python API: [`docs/api.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/docs/api.md). Release notes: [`CHANGELOG.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/CHANGELOG.md).
  Contributing: [`CONTRIBUTING.md`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/CONTRIBUTING.md). Citation: [`CITATION.cff`](https://github.com/MACVXACE/edf-privacy-audit/blob/main/CITATION.cff).
