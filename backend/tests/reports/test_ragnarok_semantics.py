"""F4.17 — HTML/PDF a11y semantics.

Every ``<th>`` inside a table carries ``scope="col"``; the donut and the exposure
gauge are informative images (``role="img"`` with a data-derived ``aria-label``); the
decorative cover wave is ``aria-hidden``. These are the DOM-level preconditions for the
``pdfinfo`` ``Tagged: yes`` the reference PDF reports.
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="scan-sem-1",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            Finding(
                finding_id="c1",
                severity="critical",
                title="Remote code execution",
                description="Paid detail. " * 6,
                recommendation="Patch.",
                cwe="CWE-94",
                cvss=9.6,
                affected_endpoint="https://api.svalbard.ca/x",
            ),
            Finding(
                finding_id="h1",
                severity="high",
                title="SQL injection",
                description="Paid detail. " * 6,
                recommendation="Parameterise.",
                cwe="CWE-89",
                cvss=8.1,
                affected_endpoint="https://api.svalbard.ca/q",
            ),
            Finding(
                finding_id="m1",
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
        "brand": {"company": "Svalbard Security"},
    }


def _html(tier_str: str, rt: ReportTier) -> str:
    projected = classify_for_tier(_data(), rt)
    return render_document_html(projected, tier=tier_str, document="full_report", context=_ctx())


def test_every_table_header_cell_has_scope_col() -> None:
    html = _html("valhalla", ReportTier.VALHALLA)
    assert '<th scope="col"' in html, "no column header found — fixture should render tables"
    # After normalisation every "<th" cell must carry the scope. Exclude "<thead>",
    # which also begins with the "<th" token but is a section element, not a cell.
    tails = [t for t in html.split("<th")[1:] if not t.startswith("ead")]
    bad = [t[:40] for t in tails if not t.startswith(' scope="col"')]
    assert not bad, f"bare <th without scope: {bad}"


def test_donut_is_an_informative_image() -> None:
    html = _html("valhalla", ReportTier.VALHALLA)
    assert 'role="img" aria-label="Findings by severity: 3 total —' in html
    assert "1 critical, 1 high, 1 medium, 0 low, 0 info." in html


def test_exposure_gauge_is_an_informative_image() -> None:
    html = _html("valhalla", ReportTier.VALHALLA)
    assert 'role="img" aria-label="Overall exposure level:' in html


def test_cover_wave_is_decorative() -> None:
    for tier_str, rt in (
        ("midgard", ReportTier.MIDGARD),
        ("asgard", ReportTier.ASGARD),
        ("valhalla", ReportTier.VALHALLA),
    ):
        html = _html(tier_str, rt)
        assert '<svg class="wave" aria-hidden="true"' in html, tier_str
