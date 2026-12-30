# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `scripts/verify_paper.py` and `tests/test_verify_paper.py`: rebuild every number in `paper/main.tex` and
  `paper/main.pdf` from the committed results, and fail on a changed or untraced number.
- `audit.yml` regenerates `web/src/data` and fails if it differs from the committed files, so stale bundled data is
  caught on pull requests and not only by the Pages deploy on `main`.
- `audit.yml` runs `action.yml` itself on a clean and a leaky synthetic file: the first must pass, the second must be
  refused for its findings, with no planted text in the DataBOM.

### Fixed

- `paper/`: rewritten for v2.1.0. The v2.0.0 manuscript presented the `*_scans.tsv` `acq_time` check as a measured
  zero; the census-v1 pattern could not match BIDS date-times, so that result is withdrawn. The sampling
  description and the figure caption are corrected.
- `README.md` and the web census tab show the recorded `*_scans.tsv` breakdown instead of a zero count.

## [2.1.0] - 2026-12-25

### Added

- `edf-privacy-audit scrub SRC -o DST [--keep-vocab FILE] [--keep-time] [--databom FILE] [--json]`: writes a scrubbed
  copy and refuses (writes nothing) unless six checks pass: size, geometry, `signal_sha256`, timekeeping onsets,
  kept allowlisted annotations, and a clean re-scan. Preserves BDF `0xFF BIOSEMI` 24-bit headers, EDF+D record
  onsets and gaps, and every sample byte.
- `--keep-vocab FILE` for `scan`, `databom` and `scrub`: exact UTF-8 annotation descriptions that are not counted
  as free text (empty by default, so v2.0.2 behaviour is unchanged without it).
- `databom --redact-paths`, `databom` coverage properties (`records_scanned`, `annotation_bytes_scanned`,
  `trailing_bytes`, `signal_sha256`, `startdate_class`) and `files_incomplete`.
- Integrity findings: `UNKNOWN_VERSION_FIELD`, `HEADER_GEOMETRY_MISMATCH`, `RECORD_COUNT_MISMATCH`, `NREC_UNKNOWN`,
  `TAL_MALFORMED`, `TIMEKEEPING_TAL_MISSING`, `NON_MONOTONIC_RECORD_ONSETS`. A file with one is reported as
  `incomplete` and fails `--strict`.
- Findings `MALFORMED_STARTDATE`, `HEADER_NON_ASCII`, `TAL_NON_UTF8`, `TAL_GARBAGE_AFTER_PADDING`; every finding
  carries byte `spans` (offset, length) and `span_count`. Scan JSON gains `ruleset`, `audit_status`, `coverage`
  and `allowlisted_descriptions`.
- Modules `layout.py`, `tal.py`, `rules.py` (ruleset `epa-2.1`) and `scrub.py`.
- `web/`: zero-upload browser workbench (TypeScript engine mirroring the Python one, hex inspector, in-browser
  scrub up to 128 MiB, leak-matrix and census tabs built from `results/*.json`), `.github/workflows/pages.yml`, and
  a `web` CI job.
- Parity corpus: `testkit/parity/spec.json` (hand-written), `testkit/gen_parity_corpus.py` (28 named cases, 200
  seeded mutants, pinned hashes), `make parity`; `audit/check_scrub.py` and `make scrub-check`;
  `scripts/benchmark.py` and `results/benchmarks.json`; vendored CycloneDX 1.7 schemas in `tests/schemas/`.

### Changed

- `scan` streams: it reads headers and annotation spans with seek + read instead of loading the whole file.
- `scan` and `databom` share one rule table. Patient placeholders are the union of the v2.0.2 sets; `xx.xx.xx`
  and `XX.XX.XX` no longer fail `databom`; `01.01.01` no longer fails `scan`; `85.01.01` and impossible dates such
  as `31.02.99` are `MALFORMED_STARTDATE` (medium) in both, instead of `REAL_STARTDATE` (scan) or a placeholder
  (databom).
- `databom` now reports signal-header and annotation findings, so some v2.0 `pass` files become `fail`. A file
  that cannot be parsed is `incomplete` (fails `--strict`) instead of being checked on bytes 0-255 only.
- `NONSTANDARD_RESERVED` now also flags text after the `EDF+C`/`EDF+D`/`BDF+C`/`BDF+D` marker.
- `tests/test_databom.py`: the helper that wrote a bare 256-byte header (not a parseable EDF) now writes a minimal
  valid EDF+C with the same header text; a new test pins that the bare header is `incomplete`.
- DataBOM `declarations`: `mitigationStrategies` and `evidence` now point at real `declarations.evidence`
  `bom-ref` entries; the explanation moved to `reasoning`.
- `pyproject.toml`: removed the `hipaa` keyword; `test` extra adds `jsonschema`.

### Fixed

- Three silent false negatives in v2.0.2 `scan` and `databom`: a TAL in a trailing partial record, a header that
  under-declares the record count, and a `0xFF` version field without `BIOSEMI` each hid annotation text from both.
- ISO dates followed by `T` (BIDS `acq_time`, e.g. `2024-03-15T09:30:00`) were never matched by the `\b...\b`
  pattern in `databom` and in signal-header date checks.

### Security

- `action.yml` passes inputs through `env:` and quoted shell arrays instead of interpolating `${{ inputs.* }}` into
  the script, and pins `edf-privacy-audit==2.1.0`.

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

[2.1.0]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v2.1.0
[2.0.2]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v2.0.2
[2.0.1]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v2.0.1
[2.0.0]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v2.0.0
[1.2.0]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v1.2.0
[1.1.0]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v1.1.0
[1.0.0]: https://github.com/MACVXACE/edf-privacy-audit/releases/tag/v1.0.0
