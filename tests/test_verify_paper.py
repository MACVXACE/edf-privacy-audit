"""scripts/verify_paper.py passes on the committed paper and fails on planted errors."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "verify_paper.py"
TEX = (ROOT / "paper" / "main.tex").read_text()

_spec = importlib.util.spec_from_file_location("verify_paper", SCRIPT)
vp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vp)


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)


def test_committed_paper_passes() -> None:
    p = run()
    assert p.returncode == 0, p.stdout + p.stderr


CANARIES = {
    "hipaa": ("no runtime dependencies", "no runtime dependencies that is HIPAA compliant", "banned: HIPAA claim"),
    "dataset-id": ("public S3 bucket", "public S3 bucket (for example ds000001)", "banned: OpenNeuro dataset ID"),
    "false-zero": ("125 / 154", "0/154", "banned: false scans.tsv zero"),
    "table-number": ("582 / 731", "583 / 731", "not in main.tex: EDF/BDF plausible unmasked date"),
    "plot-value": ("(79.3,EDF Date)", "(79.4,EDF Date)", "not in main.tex: (79.3,EDF Date)"),
    "new-number": ("No waveform samples were requested.", "We checked 9999 files.", "untraced number in main.tex"),
}


@pytest.mark.parametrize("old,new,message", CANARIES.values(), ids=CANARIES)
def test_planted_error_fails(old: str, new: str, message: str, tmp_path: Path) -> None:
    assert old in TEX
    bad = tmp_path / "main.tex"
    bad.write_text(TEX.replace(old, new, 1))
    p = run("--tex", str(bad))
    assert p.returncode == 1
    assert message in p.stdout  # the specific check fired, not only the MD5 stamp


def test_edited_source_without_rebuild_fails(tmp_path: Path) -> None:
    bad = tmp_path / "main.tex"
    bad.write_text(TEX.replace("Whether those dates are real", "Whether these dates are real", 1))
    p = run("--tex", str(bad))
    assert p.returncode == 1 and p.stdout.strip() == "FAIL main.pdf was not built from this main.tex (MD5 stamp differs)"


def test_every_single_number_is_protected() -> None:
    """Change each printed number between the title and the bibliography, one at a time: all must be caught."""
    a, b = TEX.index(r"\title{"), TEX.index(r"\begin{thebibliography}")
    keys = [m.span() for m in re.finditer(r"\\cite\{[^}]*\}", TEX)]  # citation keys are not printed
    hits = [m for m in re.finditer(r"\d+", TEX)
            if a <= m.start() < b and not any(x <= m.start() < y for x, y in keys)]
    assert len(hits) > 200
    missed = []
    for m in hits:
        n = str(int(m.group()) + 1).zfill(len(m.group()))
        if not vp.check_tex(TEX[: m.start()] + n + TEX[m.end():]):
            missed.append(TEX[max(0, m.start() - 30): m.end() + 10])
    assert missed == []


@pytest.mark.parametrize("old,new", [("119 of 150", "118 of 150"), ("582 / 731", "583 / 731"), ("79.3%\n", "0.0%\n"),
                                     ("125 / 154", "0 / 154"), ("Zero-Retention", "HIPAA compliant"),
                                     ("OpenNeuro", "ds000001")])
def test_pdf_text_is_checked_too(old: str, new: str) -> None:
    text, _ = vp.pdf_text(ROOT / "paper" / "main.pdf")
    assert vp.check_pdf_text(text) == []
    assert old in text
    assert vp.check_pdf_text(text.replace(old, new, 1))


def test_readme_zero_is_rejected() -> None:
    text = (ROOT / "README.md").read_text()
    assert vp.check_readme(text) == []
    assert vp.check_readme(text.replace("125 / 28 / 1 of 154", "0 / 154"))


def test_disclosure_needs_correction_above_withdrawn_zero() -> None:
    note = (ROOT / "docs" / "openneuro_disclosure_draft.md").read_text()
    assert vp.check_disclosure(note) == []
    stripped = note[note.index("# Private Responsible Disclosure"):]
    expected = "docs/openneuro_disclosure_draft.md: scans.tsv zero without the correction above it"
    assert vp.check_disclosure(stripped) == [expected]
