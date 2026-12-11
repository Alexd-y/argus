"""F4.4 — cover page.

The cover drops the ``Client:`` / ``Domain:`` / ``Completed:`` labels. It carries one
assessment line (``{assessmentName} | {assessment type label}``), the client name and
the formatted date, plus a multi-path gradient SVG wave (decorative, aria-hidden).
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
        scan_id="scan-cov",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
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
            )
        ],
        technologies=[],
    )


def _ctx() -> dict:
    return {
        "domain": "svalbard.ca",
        "clientName": "Svalbard Co",
        "assessmentName": "svalbard.ca External Assessment",
        "completedAt": "2026-11-28T14:02:00Z",
        "brand": {"company": "Svalbard Security", "product": "Ragnarøk"},
    }


def _cover_html() -> str:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html = render_document_html(
        projected, tier="valhalla", document="executive_summary", context=_ctx()
    )
    # The cover is the <section class="cover"> … </section> block.
    i = html.index('<section class="cover">')
    j = html.index("</section>", i)
    return html[i : j + len("</section>")]


def test_cover_has_no_field_labels() -> None:
    cover = _cover_html()
    for label in ("Client:", "Domain:", "Completed:"):
        assert label not in cover, label


def test_cover_shows_assessment_line_client_and_date() -> None:
    cover = _cover_html()
    assert 'class="assess"' in cover
    # assessment type label (human form of the slug), not the raw slug.
    assert "External Compliance &amp; Control Assessment" in cover
    assert "external-compliance-control-assessment" not in cover
    assert "Svalbard Co" in cover  # client name
    assert "Nov 28, 2026, 2:02 PM UTC" in cover  # formatted date, not raw ISO
    assert "2026-11-28T14:02:00Z" not in cover


def test_cover_wave_is_multipath_and_decorative() -> None:
    cover = _cover_html()
    assert '<svg class="wave" aria-hidden="true"' in cover
    # 4-5 overlapping gradient paths building up to the solid base.
    assert cover.count("<path") >= 4
    assert "rgba(23,24,80" in cover  # the near-solid #171850 base
