"""F4.18 — page-break hygiene for small reports.

A per-document body class (doc-full-report / doc-fix-actions / doc-executive-summary)
lets the Full Report scope its top-level section breaks so the other documents, which
share the .section markup, never force them. Headings and labels never end a page.
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_css import build_css
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="scan-pb",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            Finding(
                finding_id=f"f{i}",
                severity=sev,
                title=t,
                description="x",
                recommendation="Fix.",
                cwe="CWE-94",
                cvss=cvss,
                affected_endpoint=f"https://api.svalbard.ca/f{i}",
            )
            for i, (sev, t, cvss) in enumerate(
                [("critical", "RCE", 9.5), ("high", "SQLi", 8.4), ("medium", "Verbose", 4.0)]
            )
        ],
        technologies=[],
    )


def _html(document: str) -> str:
    return render_document_html(
        classify_for_tier(_data(), ReportTier.VALHALLA),
        tier="valhalla",
        document=document,
        context={"domain": "svalbard.ca"},
    )


def test_each_document_carries_its_own_body_class() -> None:
    assert 'class="doc-full-report"' in _html("full_report")
    assert 'class="doc-fix-actions"' in _html("fix_actions")
    assert 'class="doc-executive-summary"' in _html("executive_summary")


def test_section_breaks_are_scoped_to_full_report() -> None:
    css = build_css("ACME · Confidential")
    assert ".doc-full-report .section{break-before:page;}" in css
    # The first section does not double-break after the TOC's own page break.
    assert ".doc-full-report .section:first-of-type{break-before:auto;}" in css


def test_headings_and_labels_never_end_a_page() -> None:
    css = build_css("ACME · Confidential")
    assert "h2,h3,.block-label,.lockband,.toc-title,.gauge-head,.sample-ribbon{break-after:avoid;}" in css
