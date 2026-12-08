# EDF privacy-leak audit

A reproducible, local test of whether common EDF/EDF+/BDF+ anonymizers remove identifying text
from **every** place the format can hold it, not just the main header.

> **Non-claims and scope limitations**
>
> - **Synthetic data only.** Inputs are 6 small files built by a stdlib-only generator. Nothing here
>   describes any real patient, dataset, institution or deployment.
> - **"Leaked" is a byte-level fact only.** It means a planted `ZQ`+10-char canary was found in a tool's output
>   (case-insensitive; ASCII, UTF-8 and Latin-1 decodes). It is not a claim that a tool is misdocumented.
>   Several tools state their header-only scope in their own source (quoted in the report).
> - **Default settings, pinned versions, one machine.** Not tested: non-default options, other versions, GUI or
>   binary builds, the Prerau MATLAB function (`NOT_EXECUTED_LOCALLY`: no MATLAB or Octave), PHI that is encoded,
>   split or in UTF-16, PHI inside signal samples, and re-identification risk.
> - **`signal_sha256` compares raw bytes, not physiology.** It covers non-annotation sample bytes only. A
>   mismatch means re-encoding, not proof of damage. `mne_anonymize_export` re-encodes every signal by design
>   (`export_raw` writes samples from floating-point data), so its `no` is expected.
> - **No hand-entered results.** Every count below is written by `audit/check_leaks.py` from outputs produced
>   on the run, then re-derived by `audit/verify_report.py`. `make audit` fails on any mismatch.

## Reproduce

Requires CPython, `make`, `cc`, `git`, `curl`. The pins in `testkit/requirements.txt` were frozen on CPython
3.15.2 and also install on 3.12, which CI uses (`.github/workflows/audit.yml`). Pick the interpreter with
`make audit PYTHON=python3.12`. Network is needed once, for `make setup`.

```sh
make audit          # setup -> generate 6 cases -> mne+edfio load gate -> run anonymizers -> scan -> report -> verify
make audit KEEP=1   # same, but keep anonymizer outputs in build/work for inspection
make check verify   # re-scan an existing build/work without re-running any anonymizer
make real-headers   # re-fetch the first 256 bytes of 3 PhysioNet EDFs and re-check `startdate`
make clean          # remove build/ and generated cases
```

`make setup` creates `.venv` from `testkit/requirements.txt`. It clones the Prerau toolbox at a pinned commit,
downloads `edf-anonymize.c` and checks its SHA-256, then compiles it with `cc -std=gnu89`. Third-party code is
fetched, never vendored. The only third-party code that runs is the PhysioNet C tool and the Prerau Python
function. Both were read in full before use.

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
| prerau_EDF_deidentify_m | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY |

`Sleep stage W` and `Seizure` present in all 30 executed outputs: yes. Per-run locations, signal hashes and
reload status: [`results/LEAK_AUDIT_REPORT.md`](results/LEAK_AUDIT_REPORT.md).

### Key empirical findings

1. **Annotation text survives every executed anonymizer.** TAL/Record-0 canaries leaked in **20/20** executed runs (5 tools × cases c3, c4, c5, c6; 50/50 canaries): TAL free text 15/15 runs (cases c3, c4, c6), Record-0 timekeeping-TAL extras 10/10 runs (cases c5, c6). By contrast, main-header canaries leaked in 0/10 runs (0/60 canaries); signal-header canaries leaked in 8/10 runs (40/50 canaries; removed only by: mne_anonymize_export).
2. **`prerau_EDFdeidentify_py` corrupts BDF+C input.** On `c6_bdfC_all.bdf` the output version field becomes `'0       '` (0xFF`BIOSEMI` marker lost) and the file is written as `c6_bdfC_all_deidentified.edf`; bytes after the header are unchanged (identical: yes), so the header now mis-describes 24-bit data as 16-bit (layout consistent: no). mne: ERROR (Exception: Encountered invalid byte in at least one annotations channel. You might want to); edfio: PASS_WITH_WARNINGS (EDF header indicates 10 data records, but file contains 15 records. Updating header.). Canaries leaked: 9/15.
3. **`mne-bids` copies annotation PHI into a plain-text sidecar.** In 4/4 mne-bids runs on files with TAL/Record-0 canaries (cases c3, c4, c5, c6), `sub-01_task-audit_events.tsv` contains 10/10 TAL/Record-0 canaries, in addition to the TAL inside the .edf/.bdf.
4. **`mne` drops the EDF+D gap and the post-gap annotation.** For `c4_edfD_tal_gap.edf`, the input control loads in mne with `Omitted 1 annotation(s) that were outside data range.`; the exported file's reserved field is `EDF+C` and `Photic 10Hz` present: no. edfio reads the same input with `Photic 10Hz` visible: yes. The load-side behaviour is already reported upstream: mne-tools/mne-python#13429.

### Pinned versions

| Component | Version |
|---|---|
| Python | 3.15.2 |
| mne / edfio / mne-bids | 1.13.2 / 0.4.18 / 0.20.0 (full freeze: `testkit/requirements.txt`) |
| Prerau `EDF_deidentify_toolbox` | `cc422fc4479beb233e9f9042e4d8de10f60def4e` |
| PhysioNet `edf-anonymize.c` 1.0.0 | sha256 `d2b0199ebb19f9a7d77454da09a7f5664bb7ee1e9299f504262c20a471330925` |
| Compiler | Apple clang version 21.0.0 (clang-2100.1.1.101) |

<!-- END GENERATED -->

Full per-run detail (byte offsets mapped to header fields or TAL records, signal hashes, reload status, tool
warnings, quoted source lines, real PhysioNet header dates):
[`results/LEAK_AUDIT_REPORT.md`](results/LEAK_AUDIT_REPORT.md) and the machine-readable
[`results/audit_results.json`](results/audit_results.json).

## Prior art and upstream status

Checked on GitHub on 2026-12-09. Earlier reports of the same behaviour, and tools not yet in this audit:

| Item | Status | Relation to this audit |
|---|---|---|
| [mne-python#13429](https://github.com/mne-tools/mne-python/issues/13429): `read_raw_edf` loads EDF+D as continuous | open since 2025-09-25 | Same root cause as finding 4 (load side). This audit adds the export side: output relabelled `EDF+C`, post-gap annotation dropped. |
| [mne-python#13583](https://github.com/mne-tools/mne-python/pull/13583): raise on EDF+D gaps | open PR, last activity 2026-01-29 | Proposed fix for #13429. |
| [edfio#72](https://github.com/the-siesta-group/edfio/issues/72) | closed | Maintainer states `Edf.anonymize()` does not delete annotations, consistent with the edfio rows above. |
| [pyedflib#131](https://github.com/holgern/pyedflib/issues/131): de-identify more fields in `highlevel.anonymize_edf()` | open since 2021-06-19 | `pyedflib` is not yet in this audit. |
| [Riley16/clean_eeg](https://github.com/Riley16/clean_eeg) (Penn Computational Memory Lab) | active, last push 2026-09-01 | De-identifies EDF headers and, optionally, annotations (name, regex and pronoun matching). Its README notes that technicians sometimes type patient names into annotations. Not yet in this audit. |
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
testkit/                  gen_audit_cases.py (stdlib), verify_cases.py (load gate), requirements.txt (pins)
audit/                    run_audit.py, check_leaks.py, verify_report.py, real_headers.py
results/                  audit_results.json, LEAK_AUDIT_REPORT.md, precheck_load.json, real_headers.json
ext/, build/, .venv/      fetched or built locally; git-ignored
```

## Third-party code

Fetched at setup time under its own licence and not redistributed here:

- PhysioNet `edf-anonymize` 1.0.0 (GPL-2.0-or-later, per its source header).
- Prerau Lab `EDF_deidentify_toolbox` (BSD-3-Clause, per its `LICENSE`).
