# Python API

`edf-privacy-audit` has no runtime dependencies and needs Python 3.10 or newer. The command line is
described in the [README](https://github.com/MACVXACE/edf-privacy-audit#scan-your-own-files); this page covers the
Python API.

```python
from edf_privacy_audit import scan_file, scrub_file, load_vocab, Finding, ScanReport, ScrubReport
from edf_privacy_audit.databom import generate_databom, write_databom
```

## `scan_file(path, *, keep_vocab=None) -> ScanReport`

Scans one `.edf` or `.bdf` file for identifying text left in its headers or annotations, and checks its geometry
(ruleset `epa-2.1`). The file is streamed: the headers and each record's annotation bytes are read with seek +
read, so memory use does not grow with file size. Signal samples are not read. The file is never modified.
`keep_vocab` is a set of exact UTF-8 annotation descriptions (bytes) that are not counted as free text; build it
from a file with `load_vocab(path)` (one description per line, no trimming or normalisation).

```python
report = scan_file("sub-01_eeg.edf")
if report.has_findings:
    for f in report.findings:
        print(f.severity, f.code, f.location, f.message)
```

Raises `OSError` if the file cannot be read and `ValueError` (`edf_privacy_audit.layout.LayoutError`) if the header
is truncated, a numeric field is not a plain integer, `ns < 1`, or a signal has fewer than 1 sample per record.

### Checks and finding codes

| Code | Severity | Location | Flags |
|---|---|---|---|
| `PATIENT_ID_NOT_SCRUBBED` | high | `main_header.patient` | Patient field (bytes 8-87) holds tokens other than placeholders such as `X`, `0`, `anonymous` |
| `RECORDING_ID_NOT_SCRUBBED` | high | `main_header.recording` | Recording field (bytes 88-167) holds tokens other than `Startdate` and placeholders |
| `REAL_STARTDATE` | high | `main_header.startdate` | Startdate (bytes 168-175) is a real calendar date (`dd.mm.yy`, or `dd.mm.yy` with literal `yy`) |
| `MALFORMED_STARTDATE` | medium | `main_header.startdate` | Startdate is neither a sentinel (`01.01.85`, `01.01.00`, `01.01.01`, `00.00.00`, `xx.xx.xx`, blank) nor a valid date |
| `NONSTANDARD_RESERVED` | medium | `main_header.reserved` | Main-header reserved field holds text other than `EDF+C`/`EDF+D`/`BDF+C`/`BDF+D`/`24BIT` |
| `NONSTANDARD_SIGNAL_RESERVED` | medium | `signal_header.reserved` | A per-signal reserved field is not blank |
| `SIGNAL_HEADER_DATE` | high | `signal_header.text` | A signal `label`, `transducer` or `prefiltering` field contains a date (`14-MAY-1989`, `12.11.24`, `2024-11-12`) |
| `HEADER_NON_ASCII` | medium | `main_header` / `signal_header` | A header field holds bytes outside printable ASCII 32-126 |
| `NON_EMPTY_TAL_ANNOTATIONS` | high | `tal_annotations` | Any non-blank annotation description (not in `keep_vocab`) in any `EDF Annotations`/`BDF Annotations` signal of any record, including text inside a record's timekeeping TAL |
| `TAL_NON_UTF8` | high | `tal_annotations` | An annotation is not valid UTF-8 |
| `TAL_GARBAGE_AFTER_PADDING` | high | `tal_annotations` | Non-zero bytes after an annotation span's zero padding |
| `TAL_MALFORMED` * | high | `tal_annotations` | An annotation span does not follow the TAL grammar (its text is still counted as free text) |
| `TIMEKEEPING_TAL_MISSING` * | high | `tal_annotations` | An EDF+/BDF+ record does not start with an onset + empty annotation |
| `NON_MONOTONIC_RECORD_ONSETS` * | high | `tal_annotations` | A record's onset is not later than the previous one's |
| `UNKNOWN_VERSION_FIELD` * | high | `main_header.version` | Version is neither `0` + 7 spaces nor `0xFF BIOSEMI`; records are not located |
| `HEADER_GEOMETRY_MISMATCH` * | high | `geometry` | Header-bytes field is not 256 × (ns + 1); records are not located |
| `RECORD_COUNT_MISMATCH` * | high | `geometry` | Declared record count does not match the file length, or there are trailing bytes (complete records and the partial one are still scanned) |
| `NREC_UNKNOWN` * | medium | `geometry` | `n_records` is `-1` (only valid while recording) |

\* Integrity finding: `report.audit_status` is `"incomplete"`, `databom` marks the file `incomplete` (counted as
failed), and `scrub` refuses the file.

Signal-header text is only flagged when it contains a date, so normal values such as `AgAgCl electrode` or
`HP:0.1Hz LP:75Hz` do not fail `--strict`. A name typed into `label`, `transducer` or `prefiltering` is not
detected (`scrub` blanks `transducer` and `prefiltering` anyway). `starttime` is not flagged on its own.

## `Finding`

Frozen dataclass for one potential leak.

| Field | Type | Meaning |
|---|---|---|
| `severity` | `str` | `"high"` or `"medium"` |
| `location` | `str` | Where the text was found (see table above) |
| `code` | `str` | Stable identifier (see table above) |
| `message` | `str` | Human-readable explanation; never contains raw header or annotation text |
| `sample` | `str` | Truncated raw text that triggered the finding. **May itself be PHI.** |
| `spans` | `tuple[tuple[int, int], ...]` | Up to 256 `(absolute_offset, length)` byte ranges of the flagged bytes |
| `span_count` | `int` | Total number of flagged byte ranges |

`Finding.to_dict()` returns the fields as a dict.

## `ScanReport`

Frozen dataclass returned by `scan_file`.

| Field | Type | Meaning |
|---|---|---|
| `path` | `str` | Path of the scanned file |
| `format` | `str` | `"EDF"`, `"BDF"`, or `"UNKNOWN"` (version field not recognised) |
| `is_plus` | `bool` | True for EDF+/BDF+ |
| `n_signals` | `int` | Signals in the header, including annotation signals |
| `n_records` | `int` | Complete data records found in the file (header value if records cannot be located) |
| `findings` | `tuple[Finding, ...]` | Empty when nothing was flagged |
| `coverage` | `dict` | `records_declared`, `records_scanned`, `partial_record_scanned`, `annotation_signals`, `annotation_bytes_scanned`, `trailing_bytes`, `header_bytes_scanned`, `file_bytes` |
| `allowlisted` | `int` | Annotation descriptions skipped because they are in `keep_vocab` |
| `ruleset` | `str` | `"epa-2.1"` |

`report.has_findings` is `bool(report.findings)`; `report.audit_status` is `"clean"`, `"findings"` or
`"incomplete"`. `report.to_dict()` returns a JSON-serialisable dict, the same
shape as each entry of `reports` in `edf-privacy-audit scan --json`.

## `generate_databom(target_path, *, dataset_name=None, tool_version=..., keep_vocab=(), redact_paths=False) -> dict`

Builds a CycloneDX 1.7 DataBOM for one file or a dataset directory (searched recursively). Each `.edf`, `.bdf`,
`.vmrk`, `.vhdr`, `*_scans.tsv` and `*_events.tsv` file becomes a `data` component with its SHA-256 hash and an
audit status (`pass`, `fail` or `incomplete`).

| File type | Bytes checked | Finding codes |
|---|---|---|
| `.edf` / `.bdf` | headers, every annotation span, geometry (same rules as `scan_file`) | `edfplus_birthdate_present`, `non_placeholder_patient_string`, `edfplus_recording_startdate_present`, `non_placeholder_recording_provenance`, `plausible_unmasked_startdate`, `malformed_startdate`, `nonstandard_reserved`, `signal_reserved_not_blank`, `signal_header_date`, `header_non_ascii`, `tal_free_text_present`, `tal_non_utf8`, `tal_malformed`, `edfplus_timekeeping_invalid`, `unknown_version_field`, `geometry_mismatch`, `nrec_unknown`, `truncated_header`, `unparseable_header` |
| `.vmrk` | whole file | `vmrk_embedded_timestamp`, `vmrk_comment_marker_present` |
| `*_scans.tsv` | whole file | `scans_tsv_iso_acq_time` |
| `.vhdr`, `*_events.tsv` | none (hashed only) | none |

EDF/BDF components also carry `startdate_class`, `records_scanned`, `annotation_bytes_scanned`, `trailing_bytes`,
`allowlisted_descriptions` and `signal_sha256` properties. With `redact_paths=True`, component names, `bom-ref`s
and the dataset name are replaced by `sha256:` + the first 16 hex digits of the relative path's SHA-256 (a short,
guessable path can still be found by hashing guesses). Zero retention: raw field text is classified in memory and
only finding codes are written. Unverified surfaces are listed under
`edf-privacy-audit:residual_unverified_surfaces` and in `declarations.evidence`.

```python
bom = generate_databom("bids_dataset/", redact_paths=True)
props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
props["edf-privacy-audit:overall_status"]  # "pass" or "fail" (incomplete files count as failed)
```

## `scrub_file(src, dst, *, keep_vocab=(), keep_time=False, overwrite=False) -> ScrubReport`

Writes a scrubbed copy of `src` to `dst` (never in place) and verifies it; see the README for exactly what changes.
`ScrubReport.status` is `"scrubbed"` (all six `checks` passed; output written) or `"refused"` (nothing written;
`reason` and `refused_codes` say why). Other fields: `signal_sha256_in`, `signal_sha256_out`, `output_sha256`,
`timekeeping_onsets`, `kept` (description -> count), `removed_descriptions`, `header_fields_rewritten`,
`signal_fields_blanked`. Raises `FileExistsError` if `dst` exists and `overwrite` is False, and `ValueError` if
`src` and `dst` are the same file or `src` cannot be parsed.

## `write_databom(target_path, output_path, *, dataset_name=None, tool_version=...) -> dict`

Calls `generate_databom` and writes the result to `output_path` as indented JSON, creating parent directories.
Returns the same dict.

## Command-line exit codes

| Command | `0` | `1` | `2` |
|---|---|---|---|
| `scan` | Finished; no findings, or findings without `--strict` | `--strict` and at least one finding | No `.edf`/`.bdf` found, or a file could not be read or parsed |
| `databom` | Finished; status pass, or fail without `--strict` | `--strict` and overall status `fail` | Path not found, or `--keep-vocab` unreadable |
| `scrub` | Scrubbed and all six checks passed | Refused (integrity finding or failed check); nothing written | Input unreadable or unparseable, output exists, or `--keep-vocab` unreadable |
