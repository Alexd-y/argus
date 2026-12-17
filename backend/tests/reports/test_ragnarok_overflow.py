"""F4.16 — long unbreakable strings must not break the frame.

URLs with query strings, JWTs and hashes are normal scanner output. The CSS wraps
text anywhere and gives the finding-title column ``min-width:0`` so the severity pill
stays on the page. Regression: a 300-character URL in a finding title and description
renders with the pill still present and the long string intact (wrappable).
"""

from __future__ import annotations

import re

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_css import build_css
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_LONG_URL = "https://api.svalbard.ca/v1/search?q=" + "a1b2c3d4" * 32  # >260 chars, no spaces


def _html() -> str:
    data = ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="scan-of",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="c1",
                severity="critical",
                title=f"Reflected XSS at {_LONG_URL}",
                description=f"Payload echoed unescaped at {_LONG_URL} — see the request.",
                recommendation="Encode output.",
                cwe="CWE-79",
                cvss=9.1,
                affected_endpoint=_LONG_URL,
            )
        ],
        technologies=[],
    )
    projected = classify_for_tier(data, ReportTier.VALHALLA)
    return render_document_html(
        projected, tier="valhalla", document="full_report", context={"domain": "svalbard.ca"}
    )


def test_css_wraps_text_and_shrinks_title_column() -> None:
    css = build_css("x")
    assert "overflow-wrap:anywhere" in css
    m = re.search(r"\.finding \.fhead>div:first-child\{([^}]*)\}", css)
    assert m and "min-width:0" in m.group(1), "title column must be allowed to shrink"


def test_long_url_finding_renders_with_pill_and_full_string() -> None:
    html = _html()
    # The severity pill survives (not pushed off / dropped).
    assert '<span class="pill critical">' in html
    # The 300-char URL is present intact (so it can wrap, not truncated away).
    assert _LONG_URL in html
    # No raw whitespace was injected into the URL to force a break.
    assert _LONG_URL.replace(" ", "") in html.replace("&amp;", "&")
