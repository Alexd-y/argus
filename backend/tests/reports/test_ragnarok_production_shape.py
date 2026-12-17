"""VAL-PIPE-01 / F2.0 — the production build path must render populated cards.

Builds findings exactly the way production does — a FindingRow through
``generators._finding_row_to_schema`` (NEVER the FixtureFinding subclass that
injected card fields and hid the empty-card bug) — then projects and renders each
tier. Asserts the Valhalla card carries a real affected asset, mitigation,
step list and validation, and that a Midgard locked card carries none of them.
"""

from __future__ import annotations

import datetime

import pytest
from src.reports import generators
from src.reports import ragnarok_mapping as rm
from src.reports.data_collector import FindingRow
from src.reports.generators import ReportData
from src.reports.renderers.ragnarok_csv import render_findings_csv
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

try:  # schema-shape dep (Pydantic model); ReportSummary lives in api.schemas
    from src.api.schemas import ReportSummary
except Exception:  # pragma: no cover
    ReportSummary = None  # type: ignore


def _row(fid: str, severity: str, title: str, poc: dict, *, cwe: str | None = None) -> FindingRow:
    return FindingRow(
        id=fid,
        tenant_id="t1",
        scan_id="s1",
        report_id="r1",
        severity=severity,
        title=title,
        description=f"{title} was observed on the target host during the assessment.",
        cwe=cwe,
        cvss=7.5,
        cvss_score=7.5,
        cvss_vector=None,
        exploit_demonstrated=False,
        exploit_summary=None,
        owasp_category=None,
        proof_of_concept=poc,
        confidence="likely",
        validation_status="unverified",
        evidence_quality="none",
        evidence_type=None,
        evidence_refs=[],
        reproducible_steps="1. nmap -p3389 host",  # attack repro — must NEVER be fix steps
        applicability_notes=None,
        adversarial_score=None,
        is_provable=True,
        unconfirmed_reason=None,
        created_at=datetime.datetime(2026, 11, 28, 17, 29, tzinfo=datetime.UTC),
        provenance={"source_tool": "nmap"},
    )


def _report_data() -> ReportData:
    rows = [
        _row(
            "f1",
            "critical",
            "Remote Desktop Service Exposed to the Internet",
            {"url": "https://svalbard.ca", "tool": "nmap", "observed_record": "3389/tcp open"},
        ),
        _row(
            "f2",
            "high",
            "HSTS Header Not Present on HTTPS Endpoint",
            {"url": "https://svalbard.ca", "tool": "testssl"},
        ),
        _row(
            "f3",
            "medium",
            "DMARC Record Missing",
            {"observed_record": "no DMARC record", "tool": "dns_probe"},
            cwe="CWE-16",
        ),
    ]
    findings = [generators._finding_row_to_schema(r) for r in rows]
    for fobj, wid in zip(findings, rm.assign_weakness_ids(findings), strict=True):
        fobj.weakness_id = wid
    summary = ReportSummary(critical=1, high=1, medium=1, low=0, info=0)
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        summary=summary,
        findings=findings,
        technologies=[],
    )


_CTX = {"domain": "svalbard.ca", "resolvedHosts": {"svalbard.ca": "203.0.113.1"}}


def _valhalla_doc() -> dict:
    proj = classify_for_tier(_report_data(), ReportTier.VALHALLA)
    return build_ragnarok_json(proj, tier="valhalla", context=_CTX)


def test_valhalla_json_cards_are_populated() -> None:
    doc = _valhalla_doc()
    assert doc["findings"], "no findings rendered"
    for fb in doc["findings"]:
        r = fb["ragnarok"]
        t = fb["target"]
        rem = fb["remediation"]
        assert t["host"] == "svalbard.ca"
        assert t["ipAddress"] == "203.0.113.1"
        assert r["suggestedOwner"], "owner must be set top-level"
        assert rem and rem["solution"], f"no solution for {r['weaknessId']}"
        assert rem["steps"], f"no remediation steps for {r['weaknessId']}"
        assert rem["validation"], f"no validation for {r['weaknessId']}"


def test_weakness_ids_are_sequential_and_distinct() -> None:
    ids = [fb["ragnarok"]["weaknessId"] for fb in _valhalla_doc()["findings"]]
    assert len(set(ids)) == len(ids)
    import re

    assert all(re.fullmatch(r"RGN-[A-Z]+-\d{4}", i) for i in ids)


def test_remediation_steps_are_never_reproducible_steps() -> None:
    doc = _valhalla_doc()
    for fb in doc["findings"]:
        steps = " ".join((fb["remediation"] or {}).get("steps") or [])
        assert "nmap -p3389" not in steps, "attack reproduction leaked into fix steps"


def test_evidence_summary_is_not_the_description() -> None:
    doc = _valhalla_doc()
    for fb in doc["findings"]:
        ev = fb["evidence"] or {}
        summary = ev.get("summary") or ""
        assert "was observed on the target host" not in summary  # that's the description


def test_valhalla_html_has_affected_asset_and_mitigation() -> None:
    html = render_document_html(
        classify_for_tier(_report_data(), ReportTier.VALHALLA),
        tier="valhalla",
        document="full_report",
    )
    assert "Affected Asset" in html
    assert "Mitigation" in html
    assert "How to validate the fix" in html
    assert "svalbard.ca" in html


def test_csv_owner_and_host_populated_no_space_in_host() -> None:
    csv_text = render_findings_csv(
        classify_for_tier(_report_data(), ReportTier.VALHALLA), tier="valhalla", context=_CTX
    )
    lines = [ln for ln in csv_text.splitlines() if ln.strip()]
    header = lines[0].lstrip("﻿").split(",")
    host_idx = header.index("host")
    owner_idx = header.index("owner")
    for line in lines[1:]:
        cells = line.split(",")
        assert cells[host_idx].strip(), "host column empty on production data"
        assert " " not in cells[host_idx], "host column must never contain a space (VAL-TGT-25)"
        assert cells[owner_idx].strip(), "owner column empty"


def test_midgard_locked_card_has_no_paid_detail() -> None:
    proj = classify_for_tier(_report_data(), ReportTier.MIDGARD)
    doc = build_ragnarok_json(proj, tier="midgard", context=_CTX)
    locked = [fb for fb in doc["findings"] if fb["metadata"]["labels"]["visibility"] == "locked"]
    assert locked, "expected at least one locked Midgard finding"
    for fb in locked:
        assert fb["remediation"] is None
        assert fb["evidence"] is None
        assert fb["target"]["host"] is None  # affected asset is the paid writeup's location
        # ...but the owner is NOT paid detail and must still be present.
        assert fb["ragnarok"]["suggestedOwner"]


@pytest.mark.skipif(ReportSummary is None, reason="ReportSummary unavailable")
def test_no_unassigned_owner_in_any_tier() -> None:
    for rt, tier in (
        (ReportTier.MIDGARD, "midgard"),
        (ReportTier.ASGARD, "asgard"),
        (ReportTier.VALHALLA, "valhalla"),
    ):
        doc = build_ragnarok_json(classify_for_tier(_report_data(), rt), tier=tier, context=_CTX)
        owners = {fb["ragnarok"]["suggestedOwner"] for fb in doc["findings"]}
        assert "Unassigned" not in owners
        assert all(o for o in owners)
