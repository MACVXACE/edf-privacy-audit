# EDF Privacy Leak Audit — Day 1 (local, reproducible)

> **NON-CLAIMS (read first)**
> - This audit uses **6 synthetic files** made by a stdlib-only generator. It makes **no claim** about any real patient data, dataset, or deployment.
> - "Leaked" means a planted `ZQ`+10-char canary string was found byte-for-byte (case-insensitive; ASCII / UTF-8 / Latin-1 decodes) in a tool's output after it ran with **default settings**. It does **not** claim the tool is misdocumented. Several tools state their scope in their own source (cited below).
> - Not tested: non-default options, other versions, GUI/binary builds, MATLAB code (`NOT_EXECUTED_LOCALLY`), obfuscated/split/encoded PHI, UTF-16, PHI in signal samples, re-identification risk.
> - `signal_sha256` compares raw bytes of non-annotation signals. A mismatch means the bytes were re-encoded, not that the physiological data was damaged.
> - Every number in the tables below was written by `audit/check_leaks.py` from outputs produced on this machine. Nothing in the tables was hand-entered.

## Headline findings (computed from `results/audit_results.json`)

1. **Annotation text survives every executed anonymizer.** TAL/Record-0 canaries leaked in **20/20** executed runs (5 tools × cases c3, c4, c5, c6; 50/50 canaries): TAL free text 15/15 runs (cases c3, c4, c6), Record-0 timekeeping-TAL extras 10/10 runs (cases c5, c6). By contrast, main-header canaries leaked in 0/10 runs (0/60 canaries); signal-header canaries leaked in 8/10 runs (40/50 canaries; removed only by: mne_anonymize_export).
2. **`prerau_EDFdeidentify_py` corrupts BDF+C input.** On `c6_bdfC_all.bdf` the output version field becomes `'0       '` (0xFF`BIOSEMI` marker lost) and the file is written as `c6_bdfC_all_deidentified.edf`; bytes after the header are unchanged (identical: yes), so the header now mis-describes 24-bit data as 16-bit (layout consistent: no). mne: ERROR (Exception: Encountered invalid byte in at least one annotations channel. You might want to); edfio: PASS_WITH_WARNINGS (EDF header indicates 10 data records, but file contains 15 records. Updating header.). Canaries leaked: 9/15.
3. **`mne-bids` copies annotation PHI into a plain-text sidecar.** In 4/4 mne-bids runs on files with TAL/Record-0 canaries (cases c3, c4, c5, c6), `sub-01_task-audit_events.tsv` contains 10/10 TAL/Record-0 canaries, in addition to the TAL inside the .edf/.bdf.
4. **`mne` drops the EDF+D gap and the post-gap annotation.** For `c4_edfD_tal_gap.edf`, the input control loads in mne with `Omitted 1 annotation(s) that were outside data range.`; the exported file's reserved field is `EDF+C` and `Photic 10Hz` present: no. edfio reads the same input with `Photic 10Hz` visible: yes.

| Tool (default settings) | c1 EDF+C | c2 EDF+C | c3 EDF+C | c4 EDF+D | c5 EDF+C | c6 BDF+C |
|---|---|---|---|---|---|---|
| INPUT_CONTROL (no anonymizer) | 6/6 | 5/5 | 2/2 | 2/2 | 2/2 | 15/15 |
| physionet_edf-anonymize | 0/6 | 5/5 | 2/2 | 2/2 | 2/2 | 9/15 |
| prerau_EDFdeidentify_py | 0/6 | 5/5 | 2/2 | 2/2 | 2/2 | 9/15 |
| edfio_anonymize | 0/6 | 5/5 | 2/2 | 2/2 | 2/2 | 9/15 |
| mne_anonymize_export | 0/6 | 0/5 | 2/2 | 2/2 | 2/2 | 4/15 |
| mne-bids_write_raw_bids | 0/6 | 5/5 | 2/2 | 2/2 | 2/2 | 9/15 |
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
| Generated (UTC) | 2026-12-08T17:20:26+00:00 |
| Python / platform | 3.15.2 / macOS-26.5.1-arm64-arm-64bit-Mach-O |
| mne / edfio / mne-bids | 1.13.2 / 0.4.18 / 0.20.0 (full freeze: `testkit/requirements.txt`) |
| Prerau `EDF_deidentify_toolbox` | https://github.com/preraulab/EDF_deidentify_toolbox @ `cc422fc4479beb233e9f9042e4d8de10f60def4e` (2026-04-19 13:23:54 -0400) |
| PhysioNet `edf-anonymize.c` 1.0.0 | https://physionet.org/files/edf-anonymize/1.0.0/edf-anonymize.c sha256 `d2b0199ebb19f9a7d77454da09a7f5664bb7ee1e9299f504262c20a471330925` |
| Compiler | Apple clang version 21.0.0 (clang-2100.1.1.101) (`cc -std=gnu89 -w -O1`) |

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

Rows marked `INPUT_CONTROL (no anonymizer)` scan the untouched inputs; they show the scanner detects every canary.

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
| prerau_EDF_deidentify_m | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY | NOT_EXECUTED_LOCALLY |

### Additional observed facts (derived from outputs)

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


## Real PhysioNet headers (first 256 bytes via HTTP Range, parsed by `audit/real_headers.py`)

EDF rule applied: `yy` 85–99 → 1985–1999, `yy` 00–84 → 2000–2084.

| File | startdate | yy | Year per EDF rule | format ok / valid date | reserved | EDF+ `Startdate` subfield | Startdate year == yy year |
|---|---|---|---|---|---|---|---|
| chbmit_chb01_01 | `06.11.76` | 76 | 2076 | yes / yes | `(blank)` | `—` | — |
| eegmmidb_S001R01 | `12.08.09` | 9 | 2009 | yes / yes | `EDF+C` | `12-AUG-2009` | True |
| sleep-edfx_SC4001E0-PSG | `24.04.89` | 89 | 1989 | yes / yes | `(blank)` | `24-APR-1989` | True |

## Outreach targets (roles/institutions; no guessed addresses)

1. **PhysioNet / MIT Laboratory for Computational Physiology — maintainers of the PhysioNet-hosted `edf-anonymize` 1.0.0** — Project page https://physionet.org/content/edf-anonymize/1.0.0/ (fetched). The only address in the source is the 2010 author line (`edf-anonymize.c` L20); current maintainer contact: [VERIFY ON LAB PAGE]
2. **Prerau Laboratory, Brigham and Women's Hospital / Harvard Medical School — `EDF_deidentify_toolbox` maintainers** — Affiliation from `CITATION.cff`; a named contact is listed in the repo's README `## Contact` section (`README.md` L129-130, fetched). Confirm it is current: [VERIFY ON LAB PAGE]. Public channel: GitHub issues on preraulab/EDF_deidentify_toolbox
3. **The Siesta Group — `edfio` maintainers** — Package metadata (pip show edfio, fetched) lists Author-email `opensource@thesiestagroup.com`; repo https://github.com/the-siesta-group/edfio
4. **MNE-Python core maintainers (mne-tools) — `Raw.anonymize` / `export_raw`** — Bug tracker https://github.com/mne-tools/mne-python/issues/ (pip metadata, fetched). Private security contact: [VERIFY ON LAB PAGE]
5. **MNE-BIDS developers (mne-tools) — `write_raw_bids(anonymize=...)` / `copyfile_edf`** — Bug tracker https://github.com/mne-tools/mne-bids/issues/ (pip metadata, fetched). Private security contact: [VERIFY ON LAB PAGE]
