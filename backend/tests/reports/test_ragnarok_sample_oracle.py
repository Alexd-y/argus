"""F2.5/F2.6 — table-driven mapping oracle against the reference report.

The canonical ``sample_report.json`` (55 findings) is the ground truth for the
Ragnarøk finding view. Here we treat each finding's *derived* fields
(``category``, ``weaknessType``, ``suggestedOwner``) as the expected output and
re-derive them from the *source* fields a finding actually stores (title, CWE,
OWASP, tool, tags, severity) using :mod:`src.reports.ragnarok_mapping`. If the
mapping ever regresses — a web-exposed bucket drifts back to cloud, a config
finding flips to "exposure", an owner falls through to a category default — this
test fails with the exact weakness id.

Deliberately feeds ONLY source fields (never the stored category/weaknessType/
owner_team/weakness_id), so it exercises derivation, not a passthrough.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from src.reports import ragnarok_mapping as rm

_SAMPLE = (
    Path(__file__).resolve().parents[2].parent
    / "docs"
    / "develop"
    / "report-design-reference"
    / "sample_report.json"
)


def _source_projection(finding: dict[str, Any]) -> dict[str, Any]:
    """A finding projection carrying only fields a real finding stores natively."""
    r = finding.get("ragnarok", {})
    c = finding.get("classification", {})
    s = finding.get("source", {})
    proj: dict[str, Any] = {"title": r.get("title"), "severity": r.get("severity")}
    cwe = c.get("cwe") or []
    if cwe:
        proj["cwe"] = cwe[0]
    cve = c.get("cve") or []
    if cve:
        proj["cve"] = cve[0]
    owasp = c.get("owasp") or []
    if owasp:
        proj["owasp_category"] = owasp[0]
    if c.get("tags"):
        proj["tags"] = list(c["tags"])
    if s.get("name"):
        proj["tool_name"] = s["name"]
    return proj


@pytest.fixture(scope="module")
def sample() -> list[dict[str, Any]]:
    data = json.loads(_SAMPLE.read_text(encoding="utf-8"))
    findings = data["findings"]
    assert len(findings) == 55, f"expected 55 reference findings, got {len(findings)}"
    return findings


def _ids(sample: list[dict[str, Any]], case: str) -> tuple[list[str], list[dict[str, Any]]]:
    """Projections for the whole report and the ids assign_weakness_ids derives."""
    projs = [_source_projection(f) for f in sample]
    return rm.assign_weakness_ids(projs, tenant_id=f"tenant-{case}"), projs


def test_category_slug_matches_reference(sample: list[dict[str, Any]]) -> None:
    bad = []
    for f in sample:
        got = rm.category_slug(_source_projection(f))
        exp = f["ragnarok"]["category"]
        if got != exp:
            bad.append((f["ragnarok"]["weaknessId"], f["ragnarok"]["title"], exp, got))
    assert not bad, "category_slug regressions:\n" + "\n".join(map(str, bad))


def test_weakness_type_matches_reference(sample: list[dict[str, Any]]) -> None:
    bad = []
    for f in sample:
        got = rm.weakness_type(_source_projection(f))
        exp = f["ragnarok"]["weaknessType"]
        if got != exp:
            bad.append((f["ragnarok"]["weaknessId"], f["ragnarok"]["title"], exp, got))
    assert not bad, "weakness_type regressions:\n" + "\n".join(map(str, bad))


def test_suggested_owner_matches_reference(sample: list[dict[str, Any]]) -> None:
    bad = []
    for f in sample:
        got = rm.suggested_owner(_source_projection(f))
        exp = f["remediation"]["suggestedOwner"]
        if got != exp:
            bad.append((f["ragnarok"]["weaknessId"], f["ragnarok"]["title"], exp, got))
    assert not bad, "suggested_owner regressions:\n" + "\n".join(map(str, bad))


def test_no_owner_falls_through_to_unassigned(sample: list[dict[str, Any]]) -> None:
    for f in sample:
        owner = rm.suggested_owner(_source_projection(f))
        assert owner and owner.strip() and owner.lower() != "unassigned"


def test_assigned_ids_distinct_and_well_formed(sample: list[dict[str, Any]]) -> None:
    ids, _ = _ids(sample, "a")
    assert len(ids) == 55
    assert len(set(ids)) == 55, "weakness ids must be distinct within a report"
    import re

    assert all(re.fullmatch(r"RGN-[A-Z]+-\d{4}", i) for i in ids)


def test_assigned_ids_use_three_letter_vul_prefix(sample: list[dict[str, Any]]) -> None:
    ids, _ = _ids(sample, "a")
    assert any(
        i.startswith("RGN-VUL-") for i in ids
    ), "the vulnerability finding must emit a VUL id"
    assert not any(i.startswith("RGN-VULN-") for i in ids), "never emit the 4-letter VULN prefix"


def test_assigned_id_prefix_distribution_matches_reference(sample: list[dict[str, Any]]) -> None:
    ids, _ = _ids(sample, "a")
    got = dict(Counter(i.split("-")[1] for i in ids))
    assert got == {"NET": 14, "TLS": 8, "WEB": 21, "DNS": 4, "EML": 7, "VUL": 1}


def test_assigned_ids_stable_across_render_passes(sample: list[dict[str, Any]]) -> None:
    """The nine bundle files render from one assignment — two passes must agree."""
    a, _ = _ids(sample, "x")
    b, _ = _ids(sample, "x")
    assert a == b
