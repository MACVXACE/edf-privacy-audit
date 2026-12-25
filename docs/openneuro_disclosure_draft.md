> **Correction, 2026-12-25.** The `*_scans.tsv` line in the note below ("0 / 154 (0.0%) contained unmasked ISO
> acq_time values") is withdrawn. The census-v1 date pattern ends in a `\b` word boundary, so it cannot match the
> BIDS `acq_time` form `2024-03-15T09:30:00`, and `acq_time` masking was never measured. For the 154 classified
> `*_scans.tsv` files the census recorded 125 with an `acq_time` column and no match (masked or real dates), 28 with
> no `acq_time` column and 1 empty or header-only (`results/openneuro_census_summary.json`). The EDF/BDF and
> BrainVision counts are unchanged. This correction was sent to OpenNeuro on Ticket #13183 on 2026-12-25. The note
> below is kept as sent on 2026-12-15.

# Private Responsible Disclosure — OpenNeuro / Stanford CRN

- **Target:** OpenNeuro / Stanford Center for Reproducible Neuroscience (CRN) (`openneuro@zammad.com`)
- **Subject:** Aggregate Binary-Layer Metadata Audit Findings on OpenNeuro EEG/iEEG Archives
- **Zero-Retention Notice:** Zero raw header strings, patient fields, or dataset accession IDs were stored or published.

---

Dear OpenNeuro / Stanford CRN Team,

While developing an open-source, zero-dependency BIDS/EDF privacy linter (`edf-privacy-audit`, PyPI v2.0.0), I conducted a read-only, zero-retention HTTP Range audit across all 560 public EEG (485) and iEEG (76) datasets hosted on OpenNeuro (`2026-12-14T20:21:25Z`). Only the fixed 256-byte header was fetched for EDF/BDF files and the first 8,192 bytes for BrainVision `.vmrk` and BIDS `*_scans.tsv` files (capped at 5 files per format per dataset). All pattern classification occurred in RAM; no raw header bytes, patient fields, or dataset-identifying leak lists were written to disk.

Aggregate results reveal a notable cross-layer gap between tabular BIDS hygiene and binary/marker headers:

- **BIDS `*_scans.tsv` (154 datasets audited):** `0 / 154` (0.0%) contained unmasked ISO `acq_time` values.
- **EDF/BDF fixed headers (150 datasets, 731 files):**
  - `119 / 150` datasets (79.3%; 582/731 files) contained plausible unmasked `dd.mm.yy` startdates in bytes 168–175.
  - `112 / 150` datasets (74.7%; 545/731 files) contained non-placeholder recording provenance in bytes 88–167.
  - `75 / 150` datasets (50.0%; 361/731 files) contained non-placeholder patient fields in bytes 8–87.
  - `27 / 150` datasets (18.0%; 113/731 files) matched EDF+ `DD-MMM-YYYY` birthdate patterns.
- **BrainVision `.vmrk` markers (161 datasets, 755 files):**
  - `75 / 161` datasets (46.6%; 371/755 files) contained embedded 14-digit `New Segment` acquisition timestamps, and `85 / 755` files (11.3%) contained `Comment` markers.

**Important caveat:** Because BIDS permits date-shifting and synthetic placeholders, these numbers measure unmasked pattern prevalence rather than confirmed direct PHI.

Before sharing a short empirical preprint of these aggregate statistics (with zero dataset IDs disclosed), I wanted to flag this privately in case a lightweight 256-byte EDF/BDF header check or `.vmrk` timestamp warning would be useful in `bids-validator` or OpenNeuro's pre-upload workflow. I am happy to share the reproducible zero-retention audit script (`scripts/openneuro_census.py`) or discuss a lightweight check if helpful.

Best regards,
Varun Bajpai
ORCID: 0009-0008-3604-7579
GitHub: https://github.com/MACVXACE/edf-privacy-audit
