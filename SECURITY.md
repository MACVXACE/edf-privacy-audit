# Security policy

## Supported versions

Only the latest release on [PyPI](https://pypi.org/project/edf-privacy-audit/) receives fixes.

## Reporting a vulnerability

Report privately through GitHub:
[Security → Report a vulnerability](https://github.com/MACVXACE/edf-privacy-audit/security/advisories/new).
Do not open a public issue.

In scope, for example:

- `edf-privacy-audit scan` or `databom` reporting a file as clean when it contains identifying text in a location
  the tool claims to check (see [docs/api.md](docs/api.md)).
- The DataBOM writing raw header, marker or annotation text into its output (it should contain finding codes only).
- Crashes or excessive resource use on crafted input files.

Please include a **synthetic** file that reproduces the problem. Never send real patient data.

You can expect an acknowledgement within 7 days. Fixes are released on PyPI and credited in
[CHANGELOG.md](CHANGELOG.md) unless you ask otherwise.

## PHI found in a public dataset

If this tool flags identifying information in someone else's public dataset, report it privately to the dataset
host (for OpenNeuro, through its support channels), not in a public issue here. Do not download, copy or share more
of the data than you need to describe the problem.
