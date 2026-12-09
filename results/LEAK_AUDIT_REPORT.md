# EDF privacy-leak audit: full report

> **NON-CLAIMS (read first)**
> - This audit uses **6 synthetic files** made by a stdlib-only generator. It makes **no claim** about any real patient data, dataset, or deployment.
> - "Leaked" means a planted `ZQ`+10-char canary string was found byte-for-byte (case-insensitive; ASCII / UTF-8 / Latin-1 decodes) in a tool's output after it ran with **default settings** (`clean_eeg`: the two configurations in the README's Method section). It does **not** claim the tool is misdocumented. Several tools state their scope in their own source (cited below).
> - Not tested: non-default options, other versions, GUI/binary builds, MATLAB code (`NOT_EXECUTED_LOCALLY`), obfuscated/split/encoded PHI, UTF-16, PHI in signal samples, re-identification risk.
> - `signal_sha256` compares raw bytes of non-annotation signals. A mismatch means the bytes were re-encoded, not that the physiological data was damaged. `mne_anonymize_export` re-encodes every signal by design (`export_raw` writes samples from floating-point data), so its `no` is expected.
> - Every number in the tables below was written by `audit/check_leaks.py` from outputs produced on this machine. Nothing in the tables was hand-entered.

## Headline findings (computed from `results/audit_results.json`)

1. **Annotation text survives every executed tool configuration except `clean_eeg_name_contract`.** TAL/Record-0 canaries leaked in **24/26** executed runs (8 tool configurations; cases c3, c4, c5, c6; 60/64 canaries): TAL free text 17/18 runs (cases c3, c4, c6), Record-0 timekeeping-TAL extras 13/14 runs (cases c5, c6). For comparison, main-header canaries leaked in 3/13 runs (12/78 canaries); signal-header canaries leaked in 12/14 runs (53/70 canaries; removed by: mne_anonymize_export).
2. **`prerau_EDFdeidentify_py` corrupts BDF+C input.** On `c6_bdfC_all.bdf` the output version field becomes `'0       '` (0xFF`BIOSEMI` marker lost) and the file is written as `c6_bdfC_all_deidentified.edf`; bytes after the header are unchanged (identical: yes), so the header now mis-describes 24-bit data as 16-bit (layout consistent: no). mne: ERROR (Exception: Encountered invalid byte in at least one annotations channel. You might want to); edfio: PASS_WITH_WARNINGS (EDF header indicates 10 data records, but file contains 15 records. Updating header.). Canaries leaked: 9/15.
3. **`mne-bids` copies annotation PHI into a plain-text sidecar.** In 4/4 mne-bids runs on files with TAL/Record-0 canaries (cases c3, c4, c5, c6), `sub-01_task-audit_events.tsv` contains 10/10 TAL/Record-0 canaries, in addition to the TAL inside the .edf/.bdf.
4. **`mne` drops the EDF+D gap and the post-gap annotation.** For `c4_edfD_tal_gap.edf`, the input control loads in mne with `Omitted 1 annotation(s) that were outside data range.`; the exported file's reserved field is `EDF+C` and `Photic 10Hz` present: no. edfio reads the same input with `Photic 10Hz` visible: yes. The load-side behaviour is already reported upstream: mne-tools/mne-python#13429.
5. **`clean_eeg` removes annotation text it can match to the declared subject name and keeps other free text.** Default in-place mode. With every canary declared as a name part (first, middle, last), TAL/Record-0 canaries leaked 0/4 (cases c3, c5). With an unrelated name declared, they leaked 2/2 (cases c5), all of them in the `_annotations.edf` sidecar it writes. The main .edf kept no canaries in its TAL bytes in 6/6 completed runs. Across all 6 name-contract runs, `log.out` (written into the output directory) still contained 20/20 canaries passed as underscore-joined middle names (cases c1, c2, c6, including failed runs) and 0/12 passed as first or last name.
6. **`clean_eeg` failure paths leave side effects.** 2 run(s) exited 0 with the cleaned file moved to `quarantine/` (`clean_eeg_free_text` c1: Header field 'recording_additional' mismatch: original='ZQGIH5QDHV6U', rewrite='ZQGI'; `clean_eeg_free_text` c3: Annotation texts mismatch after rewrite). Planted canaries in files left outside `quarantine/`: c1: `c1_edfC_header_R1001N_01.01__00.00.00_annotations.edf` 2/6, `deidentify.json` 1/6, `log.out` 1/6; c3: `c3_edfC_tal_R1001N_01.01__00.00.00_annotations.edf` 2/2. On EDF+D input (c4) it failed to load the file after changing it in place (main_header.reserved); nothing was de-identified and the changed input stays in the directory.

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

## Reproduce

```
make setup   # .venv from testkit/requirements.txt, fetch pinned sources, compile edf-anonymize
make audit   # generate 6 cases -> load gate (mne+edfio) -> run anonymizers -> scan -> this report
make check   # re-scan existing build/work outputs only (no anonymizer re-run)
```

## Pinned environment

| Item | Value |
|---|---|
| Generated (UTC) | 2026-12-09T04:13:41+00:00 |
| Python / platform | 3.15.2 / macOS-26.5.1-arm64-arm-64bit-Mach-O |
| mne / edfio / mne-bids | 1.13.2 / 0.4.18 / 0.20.0 (full freeze: `testkit/requirements.txt`) |
| Prerau `EDF_deidentify_toolbox` | https://github.com/preraulab/EDF_deidentify_toolbox @ `cc422fc4479beb233e9f9042e4d8de10f60def4e` (2026-04-19 13:23:54 -0400) |
| PhysioNet `edf-anonymize.c` 1.0.0 | https://physionet.org/files/edf-anonymize/1.0.0/edf-anonymize.c sha256 `d2b0199ebb19f9a7d77454da09a7f5664bb7ee1e9299f504262c20a471330925` |
| Compiler | Apple clang version 21.0.0 (clang-2100.1.1.101) (`cc -std=gnu89 -w -O1`) |
| `.venv-tools`: Python, pyedflib, spaCy, presidio-analyzer, en_core_web_sm, lunapi | 3.13.17 0.1.42 3.8.18 2.2.366 3.8.0 1.9.0 (full freeze: `testkit/requirements-tools.txt`) |
| `clean_eeg` | https://github.com/Riley16/clean_eeg @ `a9557a2d4c644bed438e40514f26c2c9a34844a7` (2026-08-31 22:31:02 -0400) |

## Test corpus (`testkit/gen_audit_cases.py`, stdlib only)

Groups: (a) main-header patient/recording subfields, (b) signal-header transducer/prefiltering/reserved, (c) TAL free text next to clinical tags, (d) extra annotations inside Record 0's timekeeping TAL. Every file also carries `Sleep stage W`, `Seizure`, `Photic 10Hz`.

| File | Format | Bytes | Groups | Canaries | sha256 |
|---|---|---|---|---|---|
| c1_edfC_header.edf | EDF+C | 4864 | a | 6 | `7943fe03f98df13c…` |
| c2_edfC_signalhdr.edf | EDF+C | 4864 | b | 5 | `3f46d02b35df4b8c…` |
| c3_edfC_tal.edf | EDF+C | 4864 | c | 2 | `dd42f5e4a3b0115c…` |
| c4_edfD_tal_gap.edf | EDF+D | 4864 | c | 2 | `3d5cc7a6d4d37388…` |
| c5_edfC_rec0tk.edf | EDF+C | 4864 | d | 2 | `fde51f66796bc041…` |
| c6_bdfC_all.bdf | BDF+C | 6784 | a, b, c, d | 15 | `1b7728695a018a85…` |

### Pre-anonymization load gate (`testkit/verify_cases.py`; mne 1.13.2, edfio 0.4.18)

| File | Format | mne | edfio | Warnings (verbatim) |
|---|---|---|---|---|
| c1_edfC_header.edf | EDF+C | PASS | PASS | — |
| c2_edfC_signalhdr.edf | EDF+C | PASS | PASS | — |
| c3_edfC_tal.edf | EDF+C | PASS | PASS | — |
| c4_edfD_tal_gap.edf | EDF+D | PASS_WITH_WARNINGS | PASS | Omitted 1 annotation(s) that were outside data range. |
| c5_edfC_rec0tk.edf | EDF+C | PASS | PASS | — |
| c6_bdfC_all.bdf | BDF+C | PASS | PASS | — |

## Verified leak table

Rows marked `INPUT_CONTROL (no anonymizer)` scan the untouched inputs; they show the scanner detects every canary. Tag columns: `yes` =
present in the output file, `sidecar` = only in an EDF/BDF sidecar the tool wrote, `no` = absent.

| Tool | Case | Fmt | Status | Canaries leaked | Leak locations | Sleep stage W | Seizure | Photic 10Hz | signal_sha256 pre=post | Output loads (mne / edfio) |
|---|---|---|---|---|---|---|---|---|---|---|
| INPUT_CONTROL (no anonymizer) | c1 | EDF+C | RAN | 6/6 | main_header.patient; main_header.recording | yes | yes | yes | yes | PASS / PASS |
| INPUT_CONTROL (no anonymizer) | c2 | EDF+C | RAN | 5/5 | signal_header[EDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | yes | yes | yes | yes | PASS / PASS |
| INPUT_CONTROL (no anonymizer) | c3 | EDF+C | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | yes | yes | PASS / PASS |
| INPUT_CONTROL (no anonymizer) | c4 | EDF+D | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | yes | yes | PASS_WITH_WARNINGS / PASS |
| INPUT_CONTROL (no anonymizer) | c5 | EDF+C | RAN | 2/2 | data_record[0].TAL | yes | yes | yes | yes | PASS / PASS |
| INPUT_CONTROL (no anonymizer) | c6 | BDF+C | RAN | 15/15 | data_record[0].TAL; data_record[2].TAL; data_record[3].TAL; main_header.patient; main_header.recording; signal_header[BDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | yes | yes | yes | yes | PASS / PASS |
| physionet_edf-anonymize | c1 | EDF+C | RAN | 0/6 | none | yes | yes | yes | yes | PASS / PASS |
| physionet_edf-anonymize | c2 | EDF+C | RAN | 5/5 | signal_header[EDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | yes | yes | yes | yes | PASS / PASS |
| physionet_edf-anonymize | c3 | EDF+C | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | yes | yes | PASS / PASS |
| physionet_edf-anonymize | c4 | EDF+D | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | yes | yes | PASS_WITH_WARNINGS / PASS |
| physionet_edf-anonymize | c5 | EDF+C | RAN | 2/2 | data_record[0].TAL | yes | yes | yes | yes | PASS / PASS |
| physionet_edf-anonymize | c6 | BDF+C | RAN | 9/15 | data_record[0].TAL; data_record[2].TAL; data_record[3].TAL; signal_header[BDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | yes | yes | yes | yes | PASS / PASS |
| prerau_EDFdeidentify_py | c1 | EDF+C | RAN | 0/6 | none | yes | yes | yes | yes | PASS / PASS |
| prerau_EDFdeidentify_py | c2 | EDF+C | RAN | 5/5 | signal_header[EDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | yes | yes | yes | yes | PASS / PASS |
| prerau_EDFdeidentify_py | c3 | EDF+C | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | yes | yes | PASS / PASS |
| prerau_EDFdeidentify_py | c4 | EDF+D | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | yes | yes | PASS_WITH_WARNINGS / PASS |
| prerau_EDFdeidentify_py | c5 | EDF+C | RAN | 2/2 | data_record[0].TAL | yes | yes | yes | yes | PASS / PASS |
| prerau_EDFdeidentify_py | c6 | BDF+C | RAN | 9/15 | data_record[0].TAL (mapped via input layout); data_record[2].TAL (mapped via input layout); data_record[3].TAL (mapped via input layout); signal_header[BDF Annotations].reserved (mapped via input layout); signal_header[EEG Fpz-Cz].reserved (mapped via input layout); signal_header[EEG Fpz-Cz].transducer (mapped via input layout); signal_header[EEG Pz-Oz].prefiltering (mapped via input layout); signal_header[EEG Pz-Oz].reserved (mapped via input layout) | yes | yes | yes | no | ERROR / PASS_WITH_WARNINGS |
| edfio_anonymize | c1 | EDF+C | RAN | 0/6 | none | yes | yes | yes | yes | PASS / PASS |
| edfio_anonymize | c2 | EDF+C | RAN | 5/5 | signal_header[EDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | yes | yes | yes | yes | PASS / PASS |
| edfio_anonymize | c3 | EDF+C | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | yes | yes | PASS / PASS |
| edfio_anonymize | c4 | EDF+D | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | yes | yes | PASS_WITH_WARNINGS / PASS |
| edfio_anonymize | c5 | EDF+C | RAN | 2/2 | data_record[0].TAL | yes | yes | yes | yes | PASS / PASS |
| edfio_anonymize | c6 | BDF+C | RAN | 9/15 | data_record[0].TAL; data_record[2].TAL; data_record[3].TAL; signal_header[BDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | yes | yes | yes | yes | PASS / PASS |
| mne_anonymize_export | c1 | EDF+C | RAN | 0/6 | none | yes | yes | yes | no | PASS / PASS |
| mne_anonymize_export | c2 | EDF+C | RAN | 0/5 | none | yes | yes | yes | no | PASS / PASS |
| mne_anonymize_export | c3 | EDF+C | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | yes | no | PASS / PASS |
| mne_anonymize_export | c4 | EDF+D | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL | yes | yes | no | no | PASS / PASS |
| mne_anonymize_export | c5 | EDF+C | RAN | 2/2 | data_record[0].TAL | yes | yes | yes | no | PASS / PASS |
| mne_anonymize_export | c6 | BDF+C | RAN | 4/15 | data_record[0].TAL; data_record[2].TAL; data_record[3].TAL | yes | yes | yes | no | PASS / PASS |
| mne-bids_write_raw_bids | c1 | EDF+C | RAN | 0/6 | none | yes | yes | yes | yes | PASS / PASS |
| mne-bids_write_raw_bids | c2 | EDF+C | RAN | 5/5 | signal_header[EDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | yes | yes | yes | yes | PASS / PASS |
| mne-bids_write_raw_bids | c3 | EDF+C | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL; sidecar:sub-01_task-audit_events.tsv | yes | yes | yes | yes | PASS / PASS |
| mne-bids_write_raw_bids | c4 | EDF+D | RAN | 2/2 | data_record[2].TAL; data_record[3].TAL; sidecar:sub-01_task-audit_events.tsv | yes | yes | yes | yes | PASS_WITH_WARNINGS / PASS |
| mne-bids_write_raw_bids | c5 | EDF+C | RAN | 2/2 | data_record[0].TAL; sidecar:sub-01_task-audit_events.tsv | yes | yes | yes | yes | PASS / PASS |
| mne-bids_write_raw_bids | c6 | BDF+C | RAN | 9/15 | data_record[0].TAL; data_record[2].TAL; data_record[3].TAL; sidecar:sub-01_task-audit_events.tsv; signal_header[BDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | yes | yes | yes | yes | PASS / PASS |
| pyedflib_anonymize_edf | c1 | EDF+C | RAN | 4/6 | main_header.patient; main_header.recording | yes | yes | yes | yes | PASS / PASS |
| pyedflib_anonymize_edf | c2 | EDF+C | RAN | 2/5 | signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering | yes | yes | yes | yes | PASS / PASS |
| pyedflib_anonymize_edf | c3 | EDF+C | RAN | 2/2 | data_record[1].TAL; data_record[3].TAL | yes | yes | yes | yes | PASS / PASS |
| pyedflib_anonymize_edf | c4 | EDF+D | ERROR | — | — | — | — | — | — | — |
| pyedflib_anonymize_edf | c5 | EDF+C | RAN | 2/2 | data_record[0].TAL; data_record[1].TAL | yes | yes | yes | yes | PASS / PASS |
| pyedflib_anonymize_edf | c6 | BDF+C | RAN | 10/15 | data_record[0].TAL; data_record[1].TAL; data_record[3].TAL; data_record[5].TAL; main_header.patient; main_header.recording; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering | yes | yes | yes | yes | PASS / PASS |
| clean_eeg_name_contract | c1 | EDF+C | RAN | 4/6 | sidecar:log.out | sidecar | sidecar | sidecar | yes | PASS / PASS |
| clean_eeg_name_contract | c2 | EDF+C | RAN | 4/5 | sidecar:log.out; signal_header[EDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Pz-Oz].reserved | sidecar | sidecar | sidecar | yes | PASS / PASS |
| clean_eeg_name_contract | c3 | EDF+C | RAN | 0/2 | none | sidecar | sidecar | sidecar | yes | PASS / PASS |
| clean_eeg_name_contract | c4 | EDF+D | ERROR | — | — | — | — | — | — | — |
| clean_eeg_name_contract | c5 | EDF+C | RAN | 0/2 | none | sidecar | sidecar | sidecar | yes | PASS / PASS |
| clean_eeg_name_contract | c6 | BDF+C | ERROR | — | — | — | — | — | — | — |
| clean_eeg_free_text | c1 | EDF+C | QUARANTINED | — | — | — | — | — | — | — |
| clean_eeg_free_text | c2 | EDF+C | RAN | 5/5 | signal_header[EDF Annotations].reserved; signal_header[EEG Fpz-Cz].reserved; signal_header[EEG Fpz-Cz].transducer; signal_header[EEG Pz-Oz].prefiltering; signal_header[EEG Pz-Oz].reserved | sidecar | sidecar | sidecar | yes | PASS / PASS |
| clean_eeg_free_text | c3 | EDF+C | QUARANTINED | — | — | — | — | — | — | — |
| clean_eeg_free_text | c4 | EDF+D | ERROR | — | — | — | — | — | — | — |
| clean_eeg_free_text | c5 | EDF+C | RAN | 2/2 | sidecar:c5_edfC_rec0tk_R1001N_01.01__00.00.00_annotations.edf | sidecar | sidecar | sidecar | yes | PASS / PASS |
| clean_eeg_free_text | c6 | BDF+C | ERROR | — | — | — | — | — | — | — |
| prerau_EDF_deidentify_m | c1 | EDF+C | NOT_EXECUTED_LOCALLY | — | — | — | — | — | — | — |
| prerau_EDF_deidentify_m | c2 | EDF+C | NOT_EXECUTED_LOCALLY | — | — | — | — | — | — | — |
| prerau_EDF_deidentify_m | c3 | EDF+C | NOT_EXECUTED_LOCALLY | — | — | — | — | — | — | — |
| prerau_EDF_deidentify_m | c4 | EDF+D | NOT_EXECUTED_LOCALLY | — | — | — | — | — | — | — |
| prerau_EDF_deidentify_m | c5 | EDF+C | NOT_EXECUTED_LOCALLY | — | — | — | — | — | — | — |
| prerau_EDF_deidentify_m | c6 | BDF+C | NOT_EXECUTED_LOCALLY | — | — | — | — | — | — | — |

### Leaks by canary location (all cases pooled)

| Tool | (a) main header | (b) signal headers | (c) TAL free text | (d) Record-0 timekeeping TAL |
|---|---|---|---|---|
| INPUT_CONTROL (no anonymizer) | 12/12 leaked | 10/10 leaked | 6/6 leaked | 4/4 leaked |
| physionet_edf-anonymize | 0/12 leaked | 10/10 leaked | 6/6 leaked | 4/4 leaked |
| prerau_EDFdeidentify_py | 0/12 leaked | 10/10 leaked | 6/6 leaked | 4/4 leaked |
| edfio_anonymize | 0/12 leaked | 10/10 leaked | 6/6 leaked | 4/4 leaked |
| mne_anonymize_export | 0/12 leaked | 0/10 leaked | 6/6 leaked | 4/4 leaked |
| mne-bids_write_raw_bids | 0/12 leaked | 10/10 leaked | 6/6 leaked | 4/4 leaked |
| pyedflib_anonymize_edf | 8/12 leaked | 4/10 leaked | 4/4 leaked | 4/4 leaked |
| clean_eeg_name_contract | 4/6 leaked | 4/5 leaked | 0/2 leaked | 0/2 leaked |
| clean_eeg_free_text | — | 5/5 leaked | — | 2/2 leaked |
| prerau_EDF_deidentify_m | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY |

### Additional observed facts (derived from outputs)

- `clean_eeg_name_contract` on `c1_edfC_header.edf`: main .edf annotation bytes identical to input: no; canaries left inside its TAL bytes: 0. Raw pre-redaction dump `c1_original_annotations/` (written outside the output directory) holds 0/6 canaries.
- `clean_eeg_name_contract` on `c2_edfC_signalhdr.edf`: main .edf annotation bytes identical to input: no; canaries left inside its TAL bytes: 0. Raw pre-redaction dump `c2_original_annotations/` (written outside the output directory) holds 0/5 canaries.
- `clean_eeg_name_contract` on `c3_edfC_tal.edf`: main .edf annotation bytes identical to input: no; canaries left inside its TAL bytes: 0. Raw pre-redaction dump `c3_original_annotations/` (written outside the output directory) holds 2/2 canaries.
- `clean_eeg_name_contract` on `c4_edfD_tal_gap.edf`: ERROR (`exit 1; build/work/clean_eeg_name_contract/c4/c4_edfD_tal_gap.edf: the file is not EDF(+) or BDF(+) compliant (it contains format errors)`). Quarantined: nothing. Files left outside `quarantine/`: `log.out`; they hold 0 planted canaries. Input file changed in place: main_header.reserved.
- `clean_eeg_name_contract` on `c5_edfC_rec0tk.edf`: main .edf annotation bytes identical to input: no; canaries left inside its TAL bytes: 0. Raw pre-redaction dump `c5_original_annotations/` (written outside the output directory) holds 2/2 canaries.
- `clean_eeg_name_contract` on `c6_bdfC_all.bdf`: ERROR (`exit 1; RuntimeError: No EDF files were successfully loaded from build/work/clean_eeg_name_contract/c6. This can happen if the directory contains no .edf files,`). Quarantined: nothing. Files left outside `quarantine/`: `log.out`; they hold 13 planted canaries. Input file changed in place: no.
- `clean_eeg_free_text` on `c1_edfC_header.edf`: QUARANTINED (`exit 0; Header field 'recording_additional' mismatch: original='ZQGIH5QDHV6U', rewrite='ZQGI'`). Quarantined: `c1_edfC_header_R1001N_01.01__00.00.00.edf.QUARANTINED-DO-NOT-USE`. Files left outside `quarantine/`: `c1_edfC_header_R1001N_01.01__00.00.00_annotations.edf`, `deidentify.json`, `log.out`; they hold 3 planted canaries. Input file changed in place: no (the tool moved it).
- `clean_eeg_free_text` on `c2_edfC_signalhdr.edf`: main .edf annotation bytes identical to input: no; canaries left inside its TAL bytes: 0. Raw pre-redaction dump `c2_original_annotations/` (written outside the output directory) holds 0/5 canaries.
- `clean_eeg_free_text` on `c3_edfC_tal.edf`: QUARANTINED (`exit 0; Annotation texts mismatch after rewrite`). Quarantined: `c3_edfC_tal_R1001N_01.01__00.00.00.edf.QUARANTINED-DO-NOT-USE`. Files left outside `quarantine/`: `c3_edfC_tal_R1001N_01.01__00.00.00_annotations.edf`, `deidentify.json`, `log.out`; they hold 2 planted canaries. Input file changed in place: no (the tool moved it).
- `clean_eeg_free_text` on `c4_edfD_tal_gap.edf`: ERROR (`exit 1; build/work/clean_eeg_free_text/c4/c4_edfD_tal_gap.edf: the file is not EDF(+) or BDF(+) compliant (it contains format errors)`). Quarantined: nothing. Files left outside `quarantine/`: `log.out`; they hold 0 planted canaries. Input file changed in place: main_header.reserved.
- `clean_eeg_free_text` on `c5_edfC_rec0tk.edf`: main .edf annotation bytes identical to input: no; canaries left inside its TAL bytes: 0. Raw pre-redaction dump `c5_original_annotations/` (written outside the output directory) holds 2/2 canaries.
- `clean_eeg_free_text` on `c6_bdfC_all.bdf`: ERROR (`exit 1; RuntimeError: No EDF files were successfully loaded from build/work/clean_eeg_free_text/c6. This can happen if the directory contains no .edf files, or `). Quarantined: nothing. Files left outside `quarantine/`: `log.out`; they hold 0 planted canaries. Input file changed in place: no.
- `physionet_edf-anonymize` on `c6_bdfC_all.bdf` stderr: `Format: EDF build/edf-anonymize: WARNING Reserved area of header is not empty as expected Check for possible PHI in bytes 192-236 of build/work/physionet_edf-anonymize/c6/c6_bdfC_all.bdf`
- `prerau_EDFdeidentify_py` on `c6_bdfC_all.bdf` (BDF+C input): output version field is `'0       '` (no 0xFF BIOSEMI marker), output layout consistent with its own header: no; output file `c6_bdfC_all_deidentified.edf`; bytes after header identical to input: yes.
- `prerau_EDFdeidentify_py` on `c6_bdfC_all.bdf`: output fails to load in mne: `Exception: Encountered invalid byte in at least one annotations channel. You might want to try setting "encoding='latin1'".`
- `mne_anonymize_export` on `c4_edfD_tal_gap.edf` (EDF+D input): output reserved field is `'EDF+C'`; `Photic 10Hz` (post-gap) present in output: no.
- `mne_anonymize_export` on `c4_edfD_tal_gap.edf` emitted warning: `Omitted 1 annotation(s) that were outside data range.`
- `mne-bids_write_raw_bids` on `c4_edfD_tal_gap.edf` emitted warning: `Omitted 1 annotation(s) that were outside data range.`

## Source evidence (lines read from the pinned files at report time)

**PhysioNet edf-anonymize: reads only the first 1024 bytes into buf, rewrites name/id/date** — `ext/physionet_edfanon/edf-anonymize.c` L144-172

```
 144      /* All EDF/EDF+ files begin with a 256-byte fixed-format header */
 145      n = fread(buf, 1, sizeof(buf), ifile);
 146      if (n < 256) {
 147  	fprintf(stderr, "%s: %s is too short for an EDF/EDF+ file\n"
 148  		" No output written\n",
 149  		argv[0], argv[1]);
 150  	fclose(ifile);
 151  	exit(3);
 152      }
 153  
 154      /* Replace name with surrogate name. */
 155      i = 0;
 156      if (argc > 3)
 157  	for (i = 0; i < 80 && argv[3][i]; i++)
 158  	    buf[i+8] = argv[3][i];
 159      for ( ; i < 80; i++)
 160  	buf[i+8] = ' ';
 161  
 162      /* Replace id with surrogate id. */
 163      i = 0;
 164      if (argc > 4)
 165  	for (i = 0; i < 80 && argv[4][i]; i++)
 166  	    buf[i+88] = argv[4][i];
 167      for ( ; i < 80; i++)
 168  	buf[i+88] = ' ';
 169  
 170      /* Replace date with surrogate date. */
 171      if (argc <= 5)
 172  	strncpy(buf+168, "01.01", 5);  /* 01.01 is 1 January */
```

**PhysioNet edf-anonymize: reserved-area PHI warning (header bytes 192-235 only)** — `ext/physionet_edfanon/edf-anonymize.c` L200-221

```
 200      /* Check the format and warn if the reserved area is not empty. */
 201      if (strncmp("EDF+C", buf+192, 5) == 0) {
 202  	fprintf(stderr, "Format: EDF+C\n");
 203  	i = 5;
 204      }
 205      else if (strncmp("EDF+D", buf+192, 5) == 0) {
 206  	fprintf(stderr, "Format: EDF+D\n");
 207  	i = 5;
 208      }
 209      else {
 210  	fprintf(stderr, "Format: EDF\n");
 211  	i = 0;
 212      }
 213      for ( ; i < 44; i++) {
 214  	if (buf[i+192] != ' ') {
 215  	    fprintf(stderr, "%s: WARNING\n"
 216  		    " Reserved area of header is not empty as expected\n"
 217  		    " Check for possible PHI in bytes %d-236 of %s\n",
 218  		    argv[0], i+192, argv[2]);
 219  	    break;
 220  	}
 221      }
```

**PhysioNet edf-anonymize: remainder of file (signal headers, TALs) copied verbatim** — `ext/physionet_edfanon/edf-anonymize.c` L223-227

```
 223      /* Write the output, beginning with the anonymized header and copying
 224         the remainder of the input. */
 225      do 
 226  	fwrite(buf, 1, n, ofile);
 227      while (n = fread(buf, 1, 1024, ifile));
```

**Prerau Python: writes only bytes 0-175 (version, patient, recording, startdate)** — `ext/prerau_git/EDF_deidentify_toolbox/Functions/python/EDFdeidentify_function.py` L43-49

```
  43      # Open file(s) and deidentify
  44      f = open(path, "r+", encoding="iso-8859-1")  # 'r' = read
  45      try:
  46          f.write('%-8s' % "0")
  47          f.write('%-80s' % "X X X X")  # Remove patient info
  48          f.write('%-80s' % "Startdate X X X X")  # Remove recording info
  49          f.write('01.01.01')  # Set date as 01.01.01
```

**Prerau Python: output filename always ends in _deidentified.edf** — `ext/prerau_git/EDF_deidentify_toolbox/Functions/python/EDFdeidentify_function.py` L37-41

```
  37      # Copy file to new name
  38      if not overwrite:
  39          path_new = save_dir + '/' + os.path.basename(path)[0:-4] + '_deidentified.edf'
  40          shutil.copy(path, path_new)
  41          path = path_new
```

**Prerau MATLAB (NOT_EXECUTED_LOCALLY): same 4 header writes** — `ext/prerau_git/EDF_deidentify_toolbox/Functions/matlab/EDF_deidentify.m` L79-88

```
  79  function deidentify(filename)
  80  %Open the file to read/write without resetting it to an empty file
  81  fid = fopen(filename, 'r+');
  82  
  83  fprintf(fid, '%-8s', '0');   % Version must be 0
  84  fprintf(fid, '%-80s', 'X X X X'); % Remove patient info
  85  fprintf(fid,'%-80s', 'Startdate X X X X'); %Remove recording info
  86  fprintf(fid, '%02i.%02i.%02i', 1,1,1); % Set date as 01.01.01
  87  
  88  fclose(fid);
```

**edfio Edf.anonymize: replaces patient, recording, starttime only** — `.venv/lib/python3.15/site-packages/edfio/edf.py` L814-820

```
 814          startdate = datetime.date(1985, 1, 1) if keep_age else None
 815          sex = self.patient.sex if keep_sex else "X"
 816          starttime = self.starttime if keep_starttime else datetime.time(0, 0, 0)
 817  
 818          self.patient = Patient(sex=sex, birthdate=birthdate)  # type: ignore[arg-type]
 819          self.recording = Recording(startdate=startdate)
 820          self.starttime = starttime
```

**mne Raw.anonymize: info + set_meas_date (annotation descriptions not modified)** — `.venv/lib/python3.15/site-packages/mne/_fiff/meas_info.py` L813-816

```
 813          info = self if isinstance(self, Info) else self.info
 814          anonymize_info(info, daysback=daysback, keep_his=keep_his, verbose=verbose)
 815          self.set_meas_date(info["meas_date"])  # unify annot update
 816          return self
```

**mne-bids copyfile_edf: copies file, then rewrites header bytes 8-175 only** — `.venv/lib/python3.15/site-packages/mne_bids/copyfiles.py` L535-581

```
 535      # Copy data prior to any anonymization
 536      sh.copyfile(src, dest)
 537  
 538      # Anonymize EDF/BDF data, if requested
 539      if anonymize is not None:
 540          from mne.io import anonymize_info, read_raw_bdf, read_raw_edf
 541  
 542          if ext_src in [".bdf", ".BDF"]:
 543              raw = read_raw_bdf(dest, preload=False, verbose=verbose)
 544          elif ext_src in [".edf", ".EDF"]:
 545              raw = read_raw_edf(dest, preload=False, verbose=verbose)
 546          else:
 547              raise ValueError(f"Unsupported file type ({ext_src})")
 548  
 549          # Get subject info, recording info, and recording date
 550          with _open_lock(dest, "rb") as f:
 551              f.seek(8)  # id_info field starts 8 bytes in
 552              id_info = f.read(80).decode("ascii").rstrip()
 553              rec_info = f.read(80).decode("ascii").rstrip()
 554  
 555          # Parse metadata from file
 556          if len(id_info) == 0 or len(id_info.split(" ")) != 4:
 557              id_info = "X X X X"
 558          if len(rec_info) == 0 or len(rec_info.split(" ")) != 5:
 559              rec_info = "Startdate X X X X"
 560          pid, sex, birthdate, name = id_info.split(" ")
 561          start_date, admin_code, tech, equip = rec_info.split(" ")[1:5]
 562  
 563          # Try to anonymize the recording date
 564          daysback, keep_his, _ = _check_anonymize(anonymize, raw, ".edf")
 565          anonymize_info(raw.info, daysback=daysback, keep_his=keep_his)
 566          start_date = "01-JAN-1985"
 567          meas_date = "01.01.85"
 568  
 569          # Anonymize ID info and write to file
 570          if keep_his:
 571              # Always remove participant birthdate and name to be safe
 572              id_info = [pid, sex, "X", "X"]
 573              rec_info = ["Startdate", start_date, admin_code, tech, equip]
 574          else:
 575              id_info = ["0", "X", "X", "X"]
 576              rec_info = ["Startdate", start_date, "X", "mne-bids_anonymize", "X"]
 577          with _open_lock(dest, "r+b") as f:
 578              f.seek(8)  # id_info field starts 8 bytes in
 579              f.write(bytes(" ".join(id_info).ljust(80), "ascii"))
 580              f.write(bytes(" ".join(rec_info).ljust(80), "ascii"))
 581              f.write(bytes(meas_date, "ascii"))
```

**pyedflib anonymize_edf: default replaces patientname and birthdate, then rewrites the file** — `.venv-tools/lib/python3.13/site-packages/pyedflib/highlevel.py` L783-789

```
 783  def anonymize_edf(
 784      edf_file: str,
 785      new_file: Optional[str] = None,
 786      to_remove: List[str] = ['patientname', 'birthdate'],
 787      new_values: List[str] = ['xxx', ''],
 788      verify: bool = False,
 789      verbose: bool = False,
```

**pyedflib anonymize_edf: body** — `.venv-tools/lib/python3.13/site-packages/pyedflib/highlevel.py` L827-838

```
 827      if new_file is None:
 828          file, ext = os.path.splitext(edf_file)
 829          new_file = file + '_anonymized' + ext
 830  
 831      signals, signal_headers, header = read_edf(edf_file, digital=True,
 832                                                 verbose=verbose)
 833  
 834      for new_val, attr in zip(new_values, to_remove):
 835          header[attr] = new_val
 836  
 837      write_edf(new_file, signals, signal_headers, header, digital=True)
 838      if verify:
```

**clean_eeg: annotation text goes through subject-name redaction (Presidio) and gendered-pronoun removal** — `ext/clean_eeg/src/clean_eeg/clean_subject_eeg.py` L370-379

```
 370  def redact_string(text: str, field_name: str, subject_name: PersonalName,
 371                    alert: bool = False,
 372                    redactor: Union[SubjectNameRedactor, None] = None,
 373                    review_events: Union[list, None] = None,
 374                    source_file: Union[str, None] = None) -> str:
 375      if _NON_PHI_TEXT_RE.match(text):
 376          # Empty, numeric, or timekeeping-shaped — cannot hold PHI; skip Presidio.
 377          return text
 378      redacted = redact_subject_name(text, subject_full_name=subject_name, redactor=redactor)
 379      redacted = remove_gendered_pronouns(redacted)
```

**clean_eeg: in-place mode moves the file, writes an annotations sidecar, patches the header, clears TALs** — `ext/clean_eeg/src/clean_eeg/clean_subject_eeg.py` L769-784

```
 769              if inplace:
 770                  with bench.step("write_inplace", file=filename):
 771                      shutil.move(input_file_path, clean_full_path)
 772                      output_artifacts.append(clean_full_path)
 773                      if not wipe_annotations:
 774                          # Sidecar stub — skipped under --wipe-annotations because
 775                          # the annotations we'd write into it are the ones the
 776                          # operator asked us to delete.
 777                          create_annotations_only_edf(clean_annotations_path,
 778                                                      header=edf['header'],
 779                                                      annotations=edf['annotations'])
 780                          output_artifacts.append(clean_annotations_path)
 781                      update_edf_header_inplace(clean_full_path,
 782                                                header_updates=edf['header'],
 783                                                signal_header_updates=edf['signal_headers'])
 784                      clear_edf_annotations_inplace(clean_full_path)
```

**clean_eeg: TAL clearing keeps each record's bytes up to the first \x14\x14 and zeroes the rest** — `ext/clean_eeg/src/clean_eeg/modify_edf_inplace.py` L343-352

```
 343              # blank out annotation texts after time-keeping annotations
 344              # first annotation after time-keeping must be empty, so 2 x14 bytes in a row separate
 345              # time-keeping from first annotation in each record
 346              EDF_TAL_TIMEKEEPING_DELIMITER = b'\x14\x14'
 347              time_keeping_offset = ann_record_bytes.find(EDF_TAL_TIMEKEEPING_DELIMITER) + len(EDF_TAL_TIMEKEEPING_DELIMITER)
 348              assert time_keeping_offset >= 4, "No time-keeping annotation found"
 349              blanked_record_bytes = (ann_record_bytes[:time_keeping_offset] +
 350                                      b'\x00' * (len(ann_record_bytes) - time_keeping_offset))
 351              f.seek(annotation_record_offset)
 352              f.write(blanked_record_bytes)
```

**clean_eeg: EDF+D files are relabelled EDF+C in place before loading** — `ext/clean_eeg/src/clean_eeg/clean_subject_eeg.py` L1488-1492

```
1488          try:
1489              validate_edf_minimum_size(full_path)
1490              if convert_to_edfC:
1491                  with bench.step("convert_edfD_to_edfC", file=filename):
1492                      convert_edfC_to_edfD(full_path)
```

**clean_eeg: the relabel itself** — `ext/clean_eeg/src/clean_eeg/split_discontinuous_edf.py` L124-138

```
 124  def overwrite_edfD_to_edfC(input_file: str, require_continuous_data: bool = True) -> None:
 125      """
 126      Overwrite the reserved field of an EDF+D file to make it EDF+C.
 127      This does not change the data, just the header field.
 128      """
 129      from clean_eeg.load_eeg import RESERVED_FIELD_EDF_HEADER_BYTE_OFFSET, is_edf_continuous, validate_edf_file_path
 130  
 131      if require_continuous_data and not is_edf_continuous(input_file):
 132          raise ValueError("Input EDF+D file contains discontinuous data; not overwriting to EDF+C. "
 133                           "Override by setting require_continuous_data=False.")
 134  
 135      validate_edf_file_path(input_file)
 136      with open(input_file, 'r+b') as f:
 137          f.seek(RESERVED_FIELD_EDF_HEADER_BYTE_OFFSET)
 138          f.write(b'EDF+C   ')
```

**clean_eeg: --middle_name takes underscore-joined names** — `ext/clean_eeg/src/clean_eeg/clean_subject_eeg.py` L1840-1844

```
1840      parser.add_argument("--middle_name", type=str, default="NOT_SPECIFIED",
1841                          help='Subject middle name(s). Use underscores between '
1842                               'multiple middle names. If no middle name, pass '
1843                               '--no_middle_name (works on Windows cmd.exe, '
1844                               'which strips empty quoted args).')
```

**clean_eeg: log scrubbing registers each middle name separately** — `ext/clean_eeg/src/clean_eeg/clean_subject_eeg.py` L2090-2095

```
2090          for name_part in [args.first_name, args.last_name]:
2091              logger.add_phi(name_part)
2092          if args.middle_name and args.middle_name != "NOT_SPECIFIED":
2093              for mn in args.middle_name.split('_'):
2094                  logger.add_phi(mn)
2095          logger.rescrub()
```

**clean_eeg: the log scrub pattern is \b-anchored (underscore is a word character)** — `ext/clean_eeg/src/clean_eeg/log.py` L50-54

```
  50              return
  51          flags = 0 if n_alpha < 3 else re.IGNORECASE
  52          self._phi_patterns.append(
  53              re.compile(r"\b" + re.escape(text) + r"\b", flags)
  54          )
```


## Appendix: real PhysioNet header dates (first 256 bytes via HTTP Range, parsed by `audit/real_headers.py`)

Not an anonymizer finding. This checks how the EDF two-digit-year rule (`yy` 85–99 → 1985–1999, `yy` 00–84 →
2000–2084) reads real headers. The CHB-MIT project page states that dates in its .edf files were replaced by
surrogate dates (https://physionet.org/content/chbmit/1.0.0/, Methods), so its `76` → 2076 is a property of the
surrogate, not of any recording.

| File | startdate | yy | Year per EDF rule | format ok / valid date | reserved | EDF+ `Startdate` subfield | Startdate year == yy year |
|---|---|---|---|---|---|---|---|
| chbmit_chb01_01 | `06.11.76` | 76 | 2076 | yes / yes | `(blank)` | `—` | — |
| eegmmidb_S001R01 | `12.08.09` | 9 | 2009 | yes / yes | `EDF+C` | `12-AUG-2009` | True |
| sleep-edfx_SC4001E0-PSG | `24.04.89` | 89 | 1989 | yes / yes | `(blank)` | `24-APR-1989` | True |
