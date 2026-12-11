"""F4.8 — table of contents + heading/card anchors.

Full Report renders a TOC of numbered sections; Fix Actions a TOC grouped by severity.
Every section heading and finding card carries an id anchor so the TOC rows are real
links. Page numbers are placeholders in HTML (filled on the second PDF pass). The
Executive Summary has no TOC.
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import (
    _anchor_pages_from_pdf,
    _toc_html,
    render_document_html,
)
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _f(fid: str, sev: str, title: str, cvss: float) -> Finding:
    return Finding(
        finding_id=fid,
        severity=sev,
        title=title,
        description="A detailed description. " * 3,
        recommendation="Remediate.",
        cwe="CWE-94",
        cvss=cvss,
        affected_endpoint=f"https://api.svalbard.ca/{fid}",
    )


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="scan-toc",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            _f("c1", "critical", "Remote code execution", 9.5),
            _f("h1", "high", "SQL injection", 8.4),
            _f("m1", "medium", "Verbose error messages", 4.0),
        ],
        technologies=[],
    )


def _fr() -> str:
    return render_document_html(
        classify_for_tier(_data(), ReportTier.VALHALLA),
        tier="valhalla",
        document="full_report",
        context={"domain": "svalbard.ca"},
    )


def _fa() -> str:
    return render_document_html(
        classify_for_tier(_data(), ReportTier.VALHALLA),
        tier="valhalla",
        document="fix_actions",
        context={"domain": "svalbard.ca"},
    )


def test_full_report_has_toc_of_numbered_sections() -> None:
    html = _fr()
    assert 'class="toc-wrap"' in html
    assert ">Contents</div>" in html
    assert 'href="#sec-' in html  # TOC rows are links to section anchors
    assert '<span class="n">' in html  # numbered rows


def test_section_headings_and_cards_carry_anchors() -> None:
    html = _fr()
    assert 'id="sec-' in html  # section headings anchored
    assert 'id="wk-' in html  # finding cards anchored


def test_fix_actions_toc_is_grouped_by_severity() -> None:
    html = _fa()
    assert 'class="toc-wrap"' in html
    assert 'href="#wk-' in html  # severity rows link to the first finding's anchor
    assert ">Critical</span>" in html  # a severity band row


def test_executive_summary_has_no_toc() -> None:
    html = render_document_html(
        classify_for_tier(_data(), ReportTier.VALHALLA),
        tier="valhalla",
        document="executive_summary",
        context={"domain": "svalbard.ca"},
    )
    assert 'class="toc-wrap"' not in html


def test_toc_page_numbers_are_placeholders_until_filled() -> None:
    html = _fr()
    assert '<span class="pg">·</span>' in html  # placeholder dot in HTML / pass 1


def test_toc_html_fills_page_numbers_from_map() -> None:
    entries = [
        {"level": 1, "number": "1", "label": "Attack Surface", "anchor": "sec-1", "token": "T1"},
    ]
    out = _toc_html(entries, {"T1": 3})
    assert '<span class="pg">3</span>' in out
    assert 'href="#sec-1"' in out


def test_anchor_pages_extraction_is_failsafe() -> None:
    # Empty tokens and unreadable bytes never raise — they return an empty map.
    assert _anchor_pages_from_pdf(b"", []) == {}
    assert _anchor_pages_from_pdf(b"not a pdf", ["RGN-NET-0001"]) == {}
