# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [2.0.2] - 2026-12-20

### Added

- `edf-privacy-audit scan --redact` replaces each finding's raw `sample` with `<redacted>` in human and `--json`
  output, so CI logs do not echo header or annotation text. Exit codes are unchanged.
- Signal-header checks in `scan_file`: `NONSTANDARD_SIGNAL_RESERVED` (medium) when a per-signal reserved field is
  not blank, and `SIGNAL_HEADER_DATE` (high) when a signal `label`, `transducer` or `prefiltering` field contains
  a date (`14-MAY-1989`, `12.11.24`, `2024-11-12`).
- `test` optional dependency (`pip install -e ".[test]"`).
- Docstrings for `scan_file`, `Finding`, `ScanReport`, `generate_databom` and `write_databom`, and
  [`docs/api.md`](docs/api.md).
- `CHANGELOG.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md` and `CITATION.cff`.

### Changed

- `scan --strict` now also fails on the two new signal-header findings.
- Finding messages no longer contain raw header values; the raw value is only in `sample`.
  `RECORDING_ID_NOT_SCRUBBED` no longer quotes the startdate, and `REAL_STARTDATE` says
  "(valid calendar date)" instead of printing the date in ISO form.
- CI: `audit.yml` runs `pytest -v tests/` on ubuntu-latest and macos-latest. `publish.yml` runs all of `tests/`
  before a release instead of only `tests/test_cli.py`, so the DataBOM tests now gate PyPI uploads.
- README: plain-English summary at the top; non-claims folded into a `<details>` block; upstream statuses updated
  to 2026-12-20; OpenNeuro census heading states the dataset and file counts; `results/` and `paper/` links are
  absolute (also in the block `audit/check_leaks.py` generates), so they work on PyPI; new sections for scanner
  usage, responsible disclosure and getting help.

## [2.0.1] - 2026-12-19

Released to PyPI on 2026-12-19; git tag `v2.0.1`. No change to scanner or DataBOM behaviour.

### Changed

- PyPI summary now reads "Zero-dependency privacy audit for EDF, EDF+, and BDF neurophysiology files (headers
  and TAL annotations)."
- `make setup` and `make real-headers` retry PhysioNet downloads (`curl --retry 5 --retry-delay 2`).

### Added

- Preprint manuscript (`paper/main.tex`) with compiled PDF, and the OpenNeuro disclosure note
  (`docs/openneuro_disclosure_draft.md`). The aggregate zero-retention findings were sent to the OpenNeuro
  Helpdesk on 2026-12-15 (Ticket #13183).

## [2.0.0] - 2026-12-15

Released to PyPI on 2026-12-14; git tag `v2.0.0`.

### Added

- `edf-privacy-audit databom`: zero-retention CycloneDX 1.7 DataBOM for EDF/BDF, BrainVision `.vmrk` and BIDS
  `*_scans.tsv` files, with SHA-256 hashes, per-file audit status, declared residual unverified surfaces and a
  `--strict` CI gate.
- Composite GitHub Action (`action.yml`) that runs the DataBOM gate.
- `scripts/openneuro_census.py`, a zero-retention HTTP Range census of 560 OpenNeuro EEG/iEEG datasets, with
  aggregate results in `results/openneuro_census_summary.json` (plus the `scripts/openneuro_pilot.py` pilot).

## [1.2.0] - 2026-12-10

### Added

- Standalone, zero-dependency `edf-privacy-audit scan` CLI and Python package (`scan_file`, `Finding`,
  `ScanReport`) checking EDF/EDF+/BDF main headers and TAL annotations, with `--json` and `--strict`.
- PyPI publishing workflow (`.github/workflows/publish.yml`).

## [1.1.0] - 2026-12-09

### Added

- CI workflow (`audit.yml`) that runs `make audit` on ubuntu-latest and macos-latest with CPython 3.12 and fails
  if the leak matrix differs from the committed results.
- `pyedflib` and `clean_eeg` in the audit harness (7 tools, 8 configurations).
- Prior art and upstream activity tables in the README.

## [1.0.0] - 2026-12-08

### Added

- Reproducible audit (`make audit`) of 5 anonymizers (PhysioNet `edf-anonymize`, Prerau Python
  `edf_deidentify`, `edfio`, `mne` export, `mne-bids`) on 6 synthetic EDF+/BDF+ files with planted canaries.
  Includes the load gate, the leak scanner, independent report verification and a PhysioNet real-header check.

[2.0.2]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v2.0.2
[2.0.1]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v2.0.1
[2.0.0]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v2.0.0
[1.2.0]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v1.2.0
[1.1.0]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v1.1.0
[1.0.0]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v1.0.0
