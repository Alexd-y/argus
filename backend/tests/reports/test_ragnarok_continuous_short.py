"""F3.7 — Continuous (Asgard) short findings.

Medium/low/info findings render as compact rows (pill · ID · title · short desc),
each severity group closed by one lavender upsell panel. Critical/high keep a full
card with the solution but WITHOUT step-by-step remediation or "How to validate"
(both Full Surface deliverables). Full Surface keeps everything.
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=1, low=1, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="SQL injection on login",
                description="Paid detail. " * 6,
                recommendation="Parameterise the query.",
                cwe="CWE-89",
                cvss=9.1,
                affected_endpoint="https://api.x.test/login",
            ),
            Finding(
                finding_id="idm",
                severity="medium",
                title="Missing security headers",
                description="The site is missing several recommended response headers. " * 2,
                recommendation="Add headers.",
                cwe="CWE-693",
                cvss=5.1,
                affected_endpoint="https://www.x.test/",
            ),
            Finding(
                finding_id="idl",
                severity="low",
                title="Cookie without SameSite attribute",
                description="A cookie is set without a SameSite attribute. " * 2,
                recommendation="Set SameSite.",
                cwe="CWE-1275",
                cvss=3.1,
                affected_endpoint="https://www.x.test/",
            ),
        ],
        technologies=[],
    )


def _ctx() -> dict:
    return {"domain": "x.test", "pricingUrl": "https://svalbard.example/pricing"}


def test_asgard_short_rows_and_group_panels_html() -> None:
    html = render_document_html(
        classify_for_tier(_data(), ReportTier.ASGARD),
        tier="asgard",
        document="full_report",
        context=_ctx(),
    )
    # Medium/low render as compact short rows, not full finding cards.
    assert 'class="short-row' in html
    # One upsell panel per short severity group, with the required phrase.
    assert "what to fix and step-by-step remediation" in html
    assert html.count('class="upsell"') >= 2  # medium group + low group
    # The upsell CTA links to the pricing URL.
    assert "svalbard.example/pricing" in html


def test_asgard_crit_high_has_solution_but_no_steps_or_validation() -> None:
    html = render_document_html(
        classify_for_tier(_data(), ReportTier.ASGARD),
        tier="asgard",
        document="full_report",
        context=_ctx(),
    )
    # The critical card keeps the solution ("Mitigation") ...
    assert "Mitigation" in html
    # ... but Continuous never ships the step-by-step list or the validation line.
    assert "How to validate the fix" not in html


def test_valhalla_keeps_steps_and_validation() -> None:
    html = render_document_html(
        classify_for_tier(_data(), ReportTier.VALHALLA),
        tier="valhalla",
        document="full_report",
        context=_ctx(),
    )
    # Full Surface renders the full writeup, including the validation line, and has no
    # short rows (every finding is a full card).
    assert "How to validate the fix" in html
    assert 'class="short-row' not in html
    assert 'class="upsell"' not in html


def test_asgard_short_rows_and_panels_md() -> None:
    md = render_markdown(
        classify_for_tier(_data(), ReportTier.ASGARD), tier="asgard", context=_ctx()
    )
    assert "what to fix and step-by-step remediation" in md
    # Short rows are compact list items, not #### finding headings.
    assert "Missing security headers" in md
    # Continuous MD carries no "How to validate" line.
    assert "How to validate" not in md


def test_valhalla_md_keeps_validation() -> None:
    md = render_markdown(
        classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx()
    )
    assert "How to validate" in md


def test_short_group_panel_counts_per_severity() -> None:
    # Two short severities (medium, low) → exactly two group panels in the HTML.
    html = render_document_html(
        classify_for_tier(_data(), ReportTier.ASGARD),
        tier="asgard",
        document="full_report",
        context=_ctx(),
    )
    assert html.count("what to fix and step-by-step remediation") == 2
