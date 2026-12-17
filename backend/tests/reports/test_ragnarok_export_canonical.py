"""F5.1 — canonical report.json structure parity with sample_report.json.

The customer-facing JSON export must reproduce *exactly* the structure of
``docs/develop/report-design-reference/sample_report.json``: every object has the
same key set as the corresponding sample object, the only top-level addition being
the single documented ``argus`` extension key. A schema generated from the sample
validates the sample and rejects a structural mutation.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_json import (
    build_ragnarok_json,
    canonical_document,
    load_schema,
)
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_SAMPLE = (
    Path(__file__).resolve().parents[2].parent
    / "docs"
    / "develop"
    / "report-design-reference"
    / "sample_report.json"
)


def _object_shapes(
    obj: object, path: str = "", acc: dict[str, set[str]] | None = None
) -> dict[str, set[str]]:
    """Map every object path → its key set. Array elements collapse to one ``[]`` path
    so a populated array in either document contributes its item shape."""
    acc = acc if acc is not None else {}
    if isinstance(obj, dict):
        acc.setdefault(path or ".", set()).update(obj.keys())
        for k, v in obj.items():
            _object_shapes(v, f"{path}.{k}", acc)
    elif isinstance(obj, list):
        for item in obj:
            _object_shapes(item, f"{path}[]", acc)
    return acc


def _full_surface_export() -> dict:
    """A Full Surface (valhalla) export built from a production-shaped finding that
    populates every sample sub-structure (cwe/owasp, http, references, frameworks)."""
    finding = Finding(
        finding_id="EXT-001",
        severity="critical",
        title="Administrative interface exposed without authentication",
        description="The admin console is reachable from the Internet with no auth. "
        "An attacker can take over the host.",
        cwe="CWE-306",
        owasp_category="A07",
        cvss=9.9,
        recommendation="Require strong authentication and restrict exposure.",
        affected_endpoint="https://app.heimdall.demo/admin",
        affected_parameter="session",
        raw_request="GET /admin HTTP/1.1\nHost: app.heimdall.demo",
        raw_response="HTTP/1.1 200 OK\nContent-Type: text/html",
        proof_of_concept={"reproducer": "curl https://app.heimdall.demo/admin"},
        lifecycle="open",
    )
    data = ReportData(
        report_id="scan-demo-external-001",
        target="heimdall.demo",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[finding],
        technologies=[],
        dark_web_monitoring={
            "monitored": True,
            "query": "heimdall.demo",
            "summary": {"accounts": 1, "sources": 1, "plaintext": 1, "hashed": 0},
            "exposures": [
                {
                    "id": "DW-1",
                    "identity": "admin@heimdall.demo",
                    "identityKind": "email",
                    "source": "combo list",
                    "secretKind": "plaintext",
                    "secret": "Sup3rSecret23",
                    "severity": "critical",
                }
            ],
        },
    )
    projected = classify_for_tier(data, ReportTier.VALHALLA)
    ctx = {
        "domain": "heimdall.demo",
        "subdomains": {
            "target": "heimdall.demo",
            "discovered": 1,
            "method": ["ct"],
            "hosts": [
                {"hostname": "app.heimdall.demo", "ipAddress": "203.0.113.10", "source": "ct"}
            ],
        },
    }
    return canonical_document(build_ragnarok_json(projected, tier="valhalla", context=ctx))


def test_top_level_keys_are_sample_plus_single_argus_extension() -> None:
    sample = json.loads(_SAMPLE.read_text(encoding="utf-8"))
    export = _full_surface_export()
    extra = set(export) - set(sample)
    assert extra == {"argus"}, f"unexpected top-level keys beyond the one extension: {extra}"
    assert set(sample) - set(export) == set(), "export is missing a canonical top-level key"


def test_object_key_sets_match_sample_apart_from_argus() -> None:
    """Every object path the sample and the export share must have an identical key
    set; the export may only add paths under the single ``argus`` extension."""
    sample = json.loads(_SAMPLE.read_text(encoding="utf-8"))
    export = _full_surface_export()
    s_shapes = _object_shapes(sample)
    e_shapes = _object_shapes(export)

    # No sample object path may be missing from the export (structural coverage).
    missing = sorted(set(s_shapes) - set(e_shapes))
    assert missing == [], f"export is missing sample object paths: {missing}"

    # Shared paths must have identical key sets. At the document root the export is
    # allowed exactly one extra key — the single documented ``argus`` extension.
    def _export_keys(path: str) -> set[str]:
        keys = e_shapes[path]
        return keys - {"argus"} if path == "." else keys

    mismatches = {
        path: (sorted(s_shapes[path]), sorted(e_shapes[path]))
        for path in s_shapes
        if path in e_shapes and s_shapes[path] != _export_keys(path)
    }
    assert mismatches == {}, f"key-set divergence from sample: {mismatches}"

    # Any extra object path in the export must live under the ``argus`` extension.
    extra = sorted(p for p in set(e_shapes) - set(s_shapes) if not p.startswith(".argus"))
    assert extra == [], f"export introduced non-argus object paths: {extra}"


def test_classification_items_are_id_name_objects() -> None:
    export = _full_surface_export()
    f = export["findings"][0]
    assert f["classification"]["cwe"] == [
        {"id": "306", "name": "Missing Authentication for Critical Function"}
    ]
    owasp = f["classification"]["owasp"]
    assert owasp and owasp[0]["id"] == "A07:2021"
    assert owasp[0]["name"] == "Identification and Authentication Failures"


def test_evidence_http_is_structured_exchange() -> None:
    export = _full_surface_export()
    http = export["findings"][0]["evidence"]["http"]
    assert len(http) == 1
    assert set(http[0]) == {"title", "request", "response", "timestamp"}
    assert "GET /admin" in http[0]["request"]
    assert "200 OK" in http[0]["response"]


def test_labels_match_sample_shape() -> None:
    export = _full_surface_export()
    labels = export["findings"][0]["metadata"]["labels"]
    assert set(labels) == {"controlAssessment", "iso27001", "soc2"}
    assert "locked" not in labels and "visibility" not in labels


def test_mutated_sample_fails_validation() -> None:
    schema = load_schema()
    validator = jsonschema.Draft202012Validator(schema)
    sample = json.loads(_SAMPLE.read_text(encoding="utf-8"))
    assert validator.is_valid(sample)

    # (a) an unexpected key anywhere violates additionalProperties:false.
    m1 = json.loads(json.dumps(sample))
    m1["findings"][0]["ragnarok"]["unexpectedField"] = "x"
    assert not validator.is_valid(m1)

    # (b) a severity outside the enum is rejected.
    m2 = json.loads(json.dumps(sample))
    m2["findings"][0]["ragnarok"]["severity"] = "catastrophic"
    assert not validator.is_valid(m2)

    # (c) evidence.http as a bare string pair (the old shape) is rejected.
    m3 = json.loads(json.dumps(sample))
    for fnd in m3["findings"]:
        if fnd["evidence"] and fnd["evidence"]["http"]:
            fnd["evidence"]["http"] = ["GET / HTTP/1.1", "HTTP/1.1 200 OK"]
            break
    assert not validator.is_valid(m3)

    # (d) cwe as a bare string (not {id,name}) is rejected.
    m4 = json.loads(json.dumps(sample))
    for fnd in m4["findings"]:
        if fnd["classification"]["cwe"]:
            fnd["classification"]["cwe"] = ["CWE-306"]
            break
    assert not validator.is_valid(m4)


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_canonical_export_validates_every_tier(tier: str) -> None:
    schema = load_schema()
    validator = jsonschema.Draft202012Validator(schema)
    rt = {
        "midgard": ReportTier.MIDGARD,
        "asgard": ReportTier.ASGARD,
        "valhalla": ReportTier.VALHALLA,
    }[tier]
    projected = classify_for_tier(
        ReportData(
            report_id="r1",
            target="x.test",
            tenant_id="t1",
            summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
            findings=[
                Finding(
                    finding_id=f"id-{i}",
                    severity=s,
                    title=f"{s} weakness {i}",
                    description="d. " * 4,
                )
                for i, s in enumerate(["critical", "high", "medium"])
            ],
            technologies=[],
        ),
        rt,
    )
    doc = canonical_document(
        build_ragnarok_json(projected, tier=tier, context={"domain": "x.test"})
    )
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    assert errors == [], [f"{list(e.path)}: {e.message}" for e in errors[:10]]
