# Contributing

Thanks for helping. Bug reports, false positives and false negatives, and small focused PRs are all welcome.

## Ground rules

- **Never commit real patient data**, or files derived from it, to issues, PRs or tests. Build test files
  synthetically, as `tests/test_cli.py` and `testkit/gen_audit_cases.py` do.
- If you found PHI in someone else's dataset, do not describe it in a public issue; see [SECURITY.md](SECURITY.md).
- The package must stay free of runtime dependencies (stdlib only).

## Development setup

```sh
python3 -m venv .venv-dev
.venv-dev/bin/pip install -e ".[test]"
.venv-dev/bin/python -m pytest -v tests/
```

## The audit harness

`make audit` reproduces the published leak matrix. It builds its own pinned virtualenvs, fetches third-party tools
at pinned commits, and fails if any count in `README.md` or `results/LEAK_AUDIT_REPORT.md` does not match
`results/audit_results.json`.

- Do not edit `results/` or the README block between `<!-- BEGIN GENERATED -->` and `<!-- END GENERATED -->` by
  hand. Both are written by `audit/check_leaks.py`.
- CI fails if a re-run changes any per-run result, so a change that alters results must commit the regenerated
  `results/audit_results.json` and explain why.

## Pull requests

1. Add or update tests for any behaviour change; `pytest -v tests/` must pass.
2. Keep changes focused and match the existing style.
3. Add a line under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md).

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE) and that you will
follow the [Code of Conduct](CODE_OF_CONDUCT.md).
