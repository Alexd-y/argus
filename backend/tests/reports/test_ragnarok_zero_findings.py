"""F4.15 — zero-finding scans are a normal, coherent outcome.

Executive Summary: a lavender "No weaknesses were identified" callout and no owner
table. Fix Actions: one callout page plus the assessment basis (no owner table, no
empty Fix Actions list). Full Report: keeps the "Findings" section with the callout and
omits the Weakness Summary / Weakness Details. The donut draws a neutral ring with
0 FINDINGS and the gauge shows the NONE arc (never LOW). The MD mirror matches.
"""

from __future__ import annotations

from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_CALLOUT = "No weaknesses were identified in this assessment."


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="scan-zero",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=0, high=0, medium=0, low=0, info=0),
        findings=[],
        technologies=[],
    )


def _ctx() -> dict:
    return {
        "domain": "svalbard.ca",
        "clientName": "Svalbard Co",
        "brand": {"company": "Svalbard Security"},
    }


def _html(document: str) -> str:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html = render_document_html(projected, tier="valhalla", document=document, context=_ctx())
    # Return only the rendered body (drop the <style> block, where kind names appear in
    # CSS comments like "Fix Plan by Owner: lavender header").
    return html[html.index("</style>") :]


def test_executive_summary_has_callout_no_owner_table() -> None:
    html = _html("executive_summary")
    assert _CALLOUT in html
    # No rendered owner table (its heading would otherwise stand empty).
    assert '<table class="owner-table"' not in html
    assert "Fix Plan by Owner" not in html
    # The donut still draws with a 0 centre and the gauge shows NONE (not LOW).
    assert ">0</text>" in html
    assert ">NONE<" in html
    assert ">LOW<" not in html


def test_fix_actions_is_one_callout_plus_basis() -> None:
    html = _html("fix_actions")
    assert _CALLOUT in html
    assert '<table class="owner-table"' not in html
    assert "Fix Plan by Owner" not in html
    # Assessment basis is present (never a bare 0 / empty list).
    assert "Unauthenticated external security observations." in html


def test_full_report_keeps_findings_section_with_callout() -> None:
    html = _html("full_report")
    assert _CALLOUT in html
    # The numbered Findings section survives…
    assert "Findings</h2>" in html
    # …but the weakness tables/details are gone.
    assert "Weakness Summary" not in html
    assert "Weakness Details" not in html


def test_md_mirrors_the_zero_finding_callout() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    md = render_markdown(projected, tier="valhalla", context=_ctx())
    assert f"> {_CALLOUT}" in md
    assert "Weakness Summary" not in md
    assert "Weakness Details" not in md
