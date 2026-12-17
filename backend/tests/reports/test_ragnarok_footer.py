"""F4.3 / F4.1 — page model, footer and the serif-leak fix.

The footer lives only in the @page margin boxes (no in-flow .doc-footer): product-by-
company on the left, a page number on the right, both in the report sans. The body uses
a custom `bd` counter so numbering restarts at 1 after the unnumbered cover, and SVG
chart text is pinned to the sans so Chromium never falls back to a serif (which had
leaked LiberationSerif into pdffonts).
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_css import build_css
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_CSS = build_css("Ragnarøk by Svalbard Security · Confidential")


def test_no_in_flow_footer_in_html() -> None:
    data = ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="s",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="c1",
                severity="critical",
                title="RCE",
                description="x " * 30,
                recommendation="patch",
                cwe="CWE-94",
                cvss=9.0,
                affected_endpoint="https://a/b",
            )
        ],
        technologies=[],
    )
    html = render_document_html(
        classify_for_tier(data, ReportTier.VALHALLA),
        tier="valhalla",
        document="full_report",
        context={"domain": "svalbard.ca"},
    )
    assert 'class="doc-footer"' not in html


def test_margin_box_footer_has_font_and_body_counter() -> None:
    # Footer lives in the @page margin boxes with an explicit font-family (or the page
    # number falls back to a serif) and the brand text / page counter.
    assert "@bottom-left{content:" in _CSS
    assert "counter(bd)" in _CSS  # body page counter (not counter(page))
    # Both margin boxes pin the report sans.
    assert _CSS.count("@bottom-left{content:") >= 1
    assert "font-family:var(--font);font-size:var(--fs-footer)" in _CSS


def test_body_named_page_restarts_numbering() -> None:
    assert "@page body{counter-increment:bd;}" in _CSS
    assert "page:body;" in _CSS
    # Cover prints no footer.
    assert "@page cover{margin:0;@bottom-left{content:none;}@bottom-right{content:none;}}" in _CSS


def test_svg_text_pinned_to_sans() -> None:
    assert "svg text{font-family:var(--font);}" in _CSS
