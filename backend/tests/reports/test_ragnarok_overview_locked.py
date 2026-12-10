"""F4.11 — Overview (free tier) locked Fix Actions.

The Overview Fix Actions is NOT a locked card per finding. It is one sample writeup (the
teaser finding as a full card with a ribbon), then one compact locked table per severity
band (coloured header ``CRITICAL · N``, a lock glyph + ID + weakness + category + pill +
"Unlocks in" chip per row), then a single upgrade panel. The per-band wording never
promises a tier something it does not deliver.
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _f(fid: str, sev: str, title: str, cwe: str, cvss: float) -> Finding:
    return Finding(
        finding_id=fid,
        severity=sev,
        title=title,
        description="A detailed paid description. " * 3,
        recommendation="Remediate.",
        cwe=cwe,
        cvss=cvss,
        affected_endpoint=f"https://api.svalbard.ca/{fid}",
    )


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="scan-ov",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=3, high=2, medium=2, low=1, info=1),
        findings=[
            _f("c1", "critical", "Remote code execution", "CWE-94", 9.5),
            _f("c2", "critical", "Default admin credentials", "CWE-1392", 9.2),
            _f("c3", "critical", "Public database dump", "CWE-200", 9.0),
            _f("h1", "high", "SQL injection", "CWE-89", 8.4),
            _f("h2", "high", "SSRF to metadata", "CWE-918", 8.1),
            _f("m1", "medium", "Verbose error messages", "CWE-209", 4.0),
            _f("m2", "medium", "Missing security header", "CWE-693", 3.8),
            _f("l1", "low", "Cookie without Secure", "CWE-614", 2.1),
            _f("i1", "info", "Server banner disclosed", "CWE-200", 0.0),
        ],
        technologies=[],
    )


def _html() -> str:
    projected = classify_for_tier(_data(), ReportTier.MIDGARD)
    return render_document_html(
        projected, tier="midgard", document="fix_actions", context={"domain": "svalbard.ca"}
    )


def test_overview_has_one_sample_writeup_with_ribbon() -> None:
    html = _html()
    assert 'class="sample-ribbon"' in html
    assert "Sample writeup — included in Overview" in html
    # The teaser is a full writeup card, not a locked card.
    assert 'class="finding full' in html
    assert '<div class="locked"' not in html  # no locked card-per-finding anymore


def test_overview_renders_a_locked_table_per_severity_band() -> None:
    html = _html()
    assert 'class="locktable"' in html
    assert 'class="lockband sev-critical"' in html
    # Band header is "CRITICAL · N" (N >= 2 critical findings are locked).
    assert "CRITICAL ·" in html
    assert 'class="lk-ico"' in html  # lock glyph per row
    # "Unlocks in" chip names the next tier.
    assert ">Unlocks in</th>" in html


def test_overview_unlock_wording_is_truthful_per_severity() -> None:
    html = _html()
    # critical/high promise evidence+fix in Continuous, steps in Full Surface.
    assert "Evidence and what to fix in Continuous. Step-by-step fix in Full Surface." in html
    # medium and below only a short description in Continuous.
    assert "Short description in Continuous. Full writeup in Full Surface." in html


def test_overview_closes_with_one_upgrade_panel() -> None:
    html = _html()
    assert html.count('class="upsell"') == 1
    assert "Upgrade to Continuous" in html
