"""Shared fixtures: the deterministic parity corpus (testkit/gen_parity_corpus.py), generated once per session."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC = json.loads((ROOT / "testkit/parity/spec.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def corpus(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("parity")
    subprocess.run(
        [sys.executable, "-I", str(ROOT / "testkit/gen_parity_corpus.py"), "--out", str(out), "--goldens",
         "--check-manifest"],
        check=True,
        capture_output=True,
    )
    return out


@pytest.fixture(scope="session")
def audit_cases(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("cases")
    subprocess.run([sys.executable, "-I", str(ROOT / "testkit/gen_audit_cases.py"), str(out)], check=True,
                   capture_output=True)
    return out
