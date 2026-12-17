"""F3.10 — Methodology & Disclaimer appendix (every tier).

Methodology paragraph, a tier-scoped techniques list (human labels, never an internal
tool name), a caveat, disclaimer bullets naming the client and the assessment window,
and the end mark ``{company} · Schema 2.1.0 · {scanId}``. The appendix is the final Full
Report section in every tier and is rendered in the MD mirror.
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.ragnarok_sections import KIND_METHODOLOGY, build_sections
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_COMPANY = "Svalbard Security"
_SCAN_ID = "scan-abc123"
_TIERS = (
    ("midgard", ReportTier.MIDGARD),
    ("asgard", ReportTier.ASGARD),
    ("valhalla", ReportTier.VALHALLA),
)
# Internal scanner names that must never appear as a "technique" label.
_TOOL_LEAKS = ("nuclei", "testssl", "whatweb", "httpx", "dalfox", "ffuf", "sqlmap", "nmap")


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id=_SCAN_ID,
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=0, medium=1, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="Remote code execution",
                description="Paid detail. " * 6,
                recommendation="Patch.",
                cwe="CWE-94",
                cvss=9.6,
                affected_endpoint="https://api.svalbard.ca/x",
            ),
            Finding(
                finding_id="idm",
                severity="medium",
                title="Verbose error messages",
                description="Paid detail. " * 6,
                recommendation="Suppress.",
                cwe="CWE-209",
                cvss=4.0,
                affected_endpoint="https://www.svalbard.ca/err",
            ),
        ],
        technologies=[],
    )


def _ctx() -> dict:
    return {
        "domain": "svalbard.ca",
        "clientName": "Svalbard Co",
        "brand": {"company": _COMPANY},
    }


def _doc(tier_str: str, rt: ReportTier) -> dict:
    return build_ragnarok_json(classify_for_tier(_data(), rt), tier=tier_str, context=_ctx())


# ---------------------------------------------------------------------------
# doc["methodology"]
# ---------------------------------------------------------------------------


def test_methodology_present_in_every_tier() -> None:
    for tier_str, rt in _TIERS:
        m = _doc(tier_str, rt)["methodology"]
        assert m is not None, tier_str
        assert m["paragraph"]
        assert m["caveat"]
        assert m["techniques"]
        assert m["disclaimer"]


def test_techniques_are_tier_scoped() -> None:
    mid = _doc("midgard", ReportTier.MIDGARD)["methodology"]["techniques"]
    asg = _doc("asgard", ReportTier.ASGARD)["methodology"]["techniques"]
    val = _doc("valhalla", ReportTier.VALHALLA)["methodology"]["techniques"]
    # Base techniques are present at every tier.
    assert any("Passive reconnaissance" in t for t in mid)
    # TLS/header techniques are Continuous+; subdomain techniques are Full Surface only.
    assert not any("TLS/SSL configuration" in t for t in mid)
    assert any("TLS/SSL configuration" in t for t in asg)
    assert not any("Subdomain discovery" in t for t in asg)
    assert any("Subdomain discovery" in t for t in val)
    assert any("TLS/SSL configuration" in t for t in val)


def test_techniques_never_name_internal_tools() -> None:
    for tier_str, rt in _TIERS:
        joined = " ".join(_doc(tier_str, rt)["methodology"]["techniques"]).lower()
        for leak in _TOOL_LEAKS:
            assert leak not in joined, (tier_str, leak)


def test_end_mark_company_schema_scan_id() -> None:
    m = _doc("valhalla", ReportTier.VALHALLA)["methodology"]
    assert m["endMark"] == f"{_COMPANY} · Schema 2.1.0 · {_SCAN_ID}"
    assert m["schemaVersion"] == "2.1.0"
    assert m["scanId"] == _SCAN_ID
    assert m["company"] == _COMPANY


def test_disclaimer_names_client_and_window() -> None:
    disclaimer = " ".join(_doc("midgard", ReportTier.MIDGARD)["methodology"]["disclaimer"])
    assert "Svalbard Co" in disclaimer  # the client
    # REAL-MID-14b — the scan window is a human calendar date, not a raw ISO timestamp.
    assert "28 November 2026" in disclaimer
    assert "2026-11-28T14:02:00Z" not in disclaimer


def test_scan_id_falls_back_to_report_data() -> None:
    # No scanId in ctx → the end mark uses ReportData.scan_id.
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.MIDGARD),
        tier="midgard",
        context={"domain": "svalbard.ca", "brand": {"company": _COMPANY}},
    )
    assert doc["methodology"]["scanId"] == _SCAN_ID


# ---------------------------------------------------------------------------
# Section wiring
# ---------------------------------------------------------------------------


def test_methodology_is_final_full_report_section_every_tier() -> None:
    for tier_str, rt in _TIERS:
        sections = build_sections(_doc(tier_str, rt), tier_str, "full_report")
        assert sections[-1].kind == KIND_METHODOLOGY, tier_str


def test_methodology_not_in_exec_summary_or_fix_actions() -> None:
    doc = _doc("valhalla", ReportTier.VALHALLA)
    for document in ("executive_summary", "fix_actions"):
        kinds = [s.kind for s in build_sections(doc, "valhalla", document)]
        assert KIND_METHODOLOGY not in kinds, document


# ---------------------------------------------------------------------------
# Rendering (HTML + MD)
# ---------------------------------------------------------------------------


def test_methodology_rendered_in_html_and_md() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html = render_document_html(projected, tier="valhalla", document="full_report", context=_ctx())
    md = render_markdown(projected, tier="valhalla", context=_ctx())
    for blob in (html, md):
        assert "Methodology & Disclaimer" in blob
        assert "Techniques" in blob
        assert "Disclaimer" in blob
        assert f"{_COMPANY} · Schema 2.1.0 · {_SCAN_ID}" in blob
        assert "Subdomain discovery" in blob  # Full Surface technique
    # HTML renders the techniques as a two-column list.
    assert "cols2" in html


def test_methodology_present_for_overview_render() -> None:
    projected = classify_for_tier(_data(), ReportTier.MIDGARD)
    html = render_document_html(projected, tier="midgard", document="full_report", context=_ctx())
    md = render_markdown(projected, tier="midgard", context=_ctx())
    for blob in (html, md):
        assert "Methodology & Disclaimer" in blob
        assert f"{_COMPANY} · Schema 2.1.0 · {_SCAN_ID}" in blob
        # Overview lists no TLS/subdomain techniques.
        assert "Subdomain discovery" not in blob
        assert "TLS/SSL configuration" not in blob
