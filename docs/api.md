# Python API

`edf-privacy-audit` has no runtime dependencies and needs Python 3.10 or newer. The command line is
described in the [README](https://github.com/MACVXACE/edf-privacy-audit#scan-your-own-files); this page covers the
Python API.

```python
from edf_privacy_audit import scan_file, Finding, ScanReport
from edf_privacy_audit.databom import generate_databom, write_databom
```

## `scan_file(path) -> ScanReport`

Scans one `.edf` or `.bdf` file for identifying text left in its header or annotations. The file is read into
memory and never modified. Signal samples are not inspected.

```python
report = scan_file("sub-01_eeg.edf")
if report.has_findings:
    for f in report.findings:
        print(f.severity, f.code, f.location, f.message)
```

Raises `OSError` if the file cannot be read and `ValueError` if the header is truncated or cannot be parsed.

### Checks and finding codes

| Code | Severity | Location | Flags |
|---|---|---|---|
| `PATIENT_ID_NOT_SCRUBBED` | high | `main_header.patient` | Patient field (bytes 8-87) holds tokens other than placeholders such as `X`, `0`, `anonymous` |
| `RECORDING_ID_NOT_SCRUBBED` | high | `main_header.recording` | Recording field (bytes 88-167) holds tokens other than `Startdate` and placeholders |
| `REAL_STARTDATE` | high | `main_header.startdate` | Startdate (bytes 168-175) is not a known sentinel such as `01.01.85` |
| `NONSTANDARD_RESERVED` | medium | `main_header.reserved` | Main-header reserved field holds text other than `EDF+C`/`EDF+D`/`BDF+C`/`BDF+D`/`24BIT` |
| `NONSTANDARD_SIGNAL_RESERVED` | medium | `signal_header.reserved` | A per-signal reserved field is not blank |
| `SIGNAL_HEADER_DATE` | high | `signal_header.text` | A signal `label`, `transducer` or `prefiltering` field contains a date (`14-MAY-1989`, `12.11.24`, `2024-11-12`) |
| `NON_EMPTY_TAL_ANNOTATIONS` | high | `tal_annotations` | Any non-empty annotation text in an `EDF Annotations`/`BDF Annotations` signal |

Signal-header text is only flagged when it contains a date, so normal values such as `AgAgCl electrode` or
`HP:0.1Hz LP:75Hz` do not fail `--strict`. A name typed into `transducer` is not detected.

## `Finding`

Frozen dataclass for one potential leak.

| Field | Type | Meaning |
|---|---|---|
| `severity` | `str` | `"high"` or `"medium"` |
| `location` | `str` | Where the text was found (see table above) |
| `code` | `str` | Stable identifier (see table above) |
| `message` | `str` | Human-readable explanation; never contains raw header or annotation text |
| `sample` | `str` | Truncated raw text that triggered the finding. **May itself be PHI.** |

`Finding.to_dict()` returns the fields as a dict.

## `ScanReport`

Frozen dataclass returned by `scan_file`.

| Field | Type | Meaning |
|---|---|---|
| `path` | `str` | Path of the scanned file |
| `format` | `str` | `"EDF"` or `"BDF"` |
| `is_plus` | `bool` | True for EDF+/BDF+ |
| `n_signals` | `int` | Signals in the header, including annotation signals |
| `n_records` | `int` | Complete data records present in the file |
| `findings` | `tuple[Finding, ...]` | Empty when nothing was flagged |

`report.has_findings` is `bool(report.findings)`. `report.to_dict()` returns a JSON-serialisable dict, the same
shape as each entry of `reports` in `edf-privacy-audit scan --json`.

## `generate_databom(target_path, *, dataset_name=None, tool_version=...) -> dict`

Builds a CycloneDX 1.7 DataBOM for one file or a dataset directory (searched recursively). Each `.edf`, `.bdf`,
`.vmrk`, `.vhdr`, `*_scans.tsv` and `*_events.tsv` file becomes a `data` component with its SHA-256 hash and an
audit status.

| File type | Bytes checked | Finding codes |
|---|---|---|
| `.edf` / `.bdf` | 0-255 | `edfplus_birthdate_present`, `non_placeholder_patient_string`, `edfplus_recording_startdate_present`, `non_placeholder_recording_provenance`, `plausible_unmasked_startdate`, `malformed_startdate`, `truncated_header` |
| `.vmrk` | first 8 KiB | `vmrk_embedded_timestamp`, `vmrk_comment_marker_present` |
| `*_scans.tsv` | first 8 KiB | `scans_tsv_iso_acq_time` |
| `.vhdr`, `*_events.tsv` | none (hashed only) | none |

Zero retention: raw field text is classified in memory and only finding codes are written. The DataBOM does not
check signal headers or TAL annotations; `metadata.properties` declares this and other unverified surfaces under
`edf-privacy-audit:residual_unverified_surfaces`. Use `scan_file` for those checks.

```python
bom = generate_databom("bids_dataset/")
props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
props["edf-privacy-audit:overall_status"]  # "pass" or "fail"
```

## `write_databom(target_path, output_path, *, dataset_name=None, tool_version=...) -> dict`

Calls `generate_databom` and writes the result to `output_path` as indented JSON, creating parent directories.
Returns the same dict.

## Command-line exit codes

| Command | `0` | `1` | `2` |
|---|---|---|---|
| `scan` | Finished; no findings, or findings without `--strict` | `--strict` and at least one finding | No `.edf`/`.bdf` found, or a file could not be read or parsed |
| `databom` | Finished; status pass, or fail without `--strict` | `--strict` and overall status `fail` | Path not found |
