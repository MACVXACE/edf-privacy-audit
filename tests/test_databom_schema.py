"""DataBOM validates against the vendored CycloneDX 1.7 schema, and every reference resolves."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

jsonschema = pytest.importorskip("jsonschema")
referencing = pytest.importorskip("referencing")

from edf_privacy_audit.databom import generate_databom  # noqa: E402

SCHEMAS = Path(__file__).resolve().parent / "schemas"
CANARY_FIELDS = ("value",)


def _validator():
    reg = referencing.Registry()
    for name in ("spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json", "bom-1.7.schema.json"):
        doc = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        res = referencing.Resource.from_contents(doc, default_specification=referencing.jsonschema.DRAFT7)
        reg = reg.with_resources([(name, res), (doc.get("$id", name), res)])
    bom_schema = json.loads((SCHEMAS / "bom-1.7.schema.json").read_text(encoding="utf-8"))
    return jsonschema.Draft7Validator(bom_schema, registry=reg, format_checker=jsonschema.FormatChecker())


def _refs_resolve(bom: dict) -> list[str]:
    refs = {c["bom-ref"] for c in bom["components"]} | {bom["metadata"]["component"]["bom-ref"]}
    refs |= {e["bom-ref"] for e in bom["declarations"]["evidence"]}
    missing = []
    for claim in bom["declarations"]["claims"]:
        for r in [claim["target"], *claim.get("evidence", []), *claim.get("mitigationStrategies", [])]:
            if r not in refs:
                missing.append(r)
    return missing


@pytest.mark.parametrize("redact", [False, True])
def test_audit_cases_databom_is_schema_valid_and_zero_retention(audit_cases, redact) -> None:
    bom = generate_databom(audit_cases, redact_paths=redact)
    errors = sorted(_validator().iter_errors(bom), key=lambda e: list(e.path))
    assert errors == [], [e.message for e in errors[:5]]
    assert _refs_resolve(bom) == []
    text = json.dumps(bom)
    manifest = json.loads((audit_cases / "manifest.json").read_text())
    for case in manifest["cases"]:
        for can in case["canaries"]:
            assert can["value"] not in text
    if redact:
        assert "c1_edfC_header" not in text and bom["metadata"]["component"]["name"] == "redacted"
    statuses = {c["name"]: {p["name"]: p["value"] for p in c["properties"]} for c in bom["components"]}
    assert all(s["edf-privacy-audit:audit_status"] == "fail" for s in statuses.values())


def test_parity_corpus_databom_is_schema_valid(corpus) -> None:
    v = _validator()
    for sub in ("named", "mutants"):
        bom = generate_databom(corpus / sub, redact_paths=True)
        errors = list(v.iter_errors(bom))
        assert errors == [], [e.message for e in errors[:5]]
        assert _refs_resolve(bom) == []
