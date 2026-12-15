Subject: Aggregate Binary-Layer Metadata Audit Findings on OpenNeuro EEG/iEEG Archives

Dear OpenNeuro / Stanford CRN Team,

While developing an open-source BIDS/EDF privacy linter (`edf-privacy-audit`), I conducted a read-only, zero-retention HTTP-Range audit (256 bytes/file for EDF/BDF; 8 KB/file for BrainVision `.vmrk` and `*_scans.tsv`) across all 560 public EEG (485) and iEEG (76) datasets on OpenNeuro.

No raw header strings, patient fields, or dataset-level PHI were stored or published. Aggregate findings show a notable gap between tabular BIDS scrubbing and binary/marker headers:
- BIDS `*_scans.tsv`: 0 / 154 datasets contained unmasked ISO `acq_time` values.
- EDF/BDF fixed headers (150 datasets, 731 files): 79.3% (119/150) contained plausible unmasked `dd.mm.yy` startdates, 74.7% (112/150) contained non-placeholder recording provenance (bytes 88-167), 50.0% (75/150) contained non-placeholder patient fields (bytes 8-87), and 18.0% (27/150) matched EDF+ `DD-MMM-YYYY` birthdate patterns (which may include shifted or placeholder dates).
- BrainVision `.vmrk` markers (161 datasets, 755 files): 46.6% (75/161) contained embedded 14-digit `New Segment` timestamps.

Before sharing a short empirical preprint of these aggregate statistics, I wanted to flag this pattern privately in case it is useful for future `bids-validator` or upload-gate checks. I am happy to share the reproducible zero-retention audit script if helpful.

Best regards,
Varun Bajpai
