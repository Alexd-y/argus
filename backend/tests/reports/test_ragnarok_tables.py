"""F4.6 / F4.7 — charts and tables.

F4.6: the category-bar fill is ``display:block`` (an inline span draws nothing).
F4.7: every header table is wrapped in ``<thead>`` (repeats across pages); the Fix
Plan by Owner table sorts by ``(-crit, -high, -med, -low, -info, owner)``, colours
non-zero critical/high cells and mutes zeros, and "Start with" names the owner's top
finding by title (not a severity word).
"""

from __future__ import annotations

import re

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_css import build_css
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _f(fid: str, sev: str, title: str, owner: str, cwe: str = "CWE-79") -> Finding:
    return Finding(
        finding_id=fid,
        severity=sev,
        title=title,
        description="Paid detail. " * 6,
        recommendation="Fix it.",
        cwe=cwe,
        cvss=7.0,
        affected_endpoint=f"https://api.svalbard.ca/{fid}",
        remediation={"suggestedOwner": owner},
    )


def _data() -> ReportData:
    # Owners are category-derived, not literal: craft titles that land in distinct
    # buckets. "Email / DNS" carries the single critical; "Web / Infrastructure"
    # carries a high + a medium — so Email/DNS must sort above it.
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="scan-tbl",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=1, medium=2, low=0, info=0),
        findings=[
            _f("t1", "high", "Deprecated TLS 1.0 protocol supported", "x", cwe="CWE-327"),
            _f("c1", "critical", "SPF record missing allows email spoofing", "x", cwe="CWE-16"),
            _f("m1", "medium", "Weak TLS cipher suite negotiated", "x", cwe="CWE-327"),
            _f("m2", "medium", "DKIM selector not published", "x", cwe="CWE-16"),
        ],
        technologies=[],
    )


_OWNER_CRIT = "Email / DNS"  # owner with the single critical
_OWNER_HIGH = "Web / Infrastructure"  # owner with the high + medium


def _ctx() -> dict:
    return {
        "domain": "svalbard.ca",
        "clientName": "Svalbard Co",
        "brand": {"company": "Svalbard Security"},
    }


def _html(document: str = "full_report") -> str:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    return render_document_html(projected, tier="valhalla", document=document, context=_ctx())


# --- F4.6 ------------------------------------------------------------------


def test_category_bar_fill_is_block() -> None:
    css = build_css("x")
    m = re.search(r"\.bars \.bar\{([^}]*)\}", css)
    assert m, ".bars .bar rule not found"
    assert "display:block" in m.group(1), "bar fill must be display:block or it draws nothing"


# --- F4.7 ------------------------------------------------------------------


def test_owner_table_sorts_by_severity_then_name() -> None:
    html = _html("executive_summary")
    body = html[html.index('class="owner-table"') :]
    i_crit = body.index(_OWNER_CRIT)
    i_high = body.index(_OWNER_HIGH)
    assert i_crit < i_high, "owner with a critical must sort above the owner with only a high"


def test_owner_table_has_thead_and_hot_cells() -> None:
    html = _html("executive_summary")
    owner = html[html.index('class="owner-table"') :]
    owner = owner[: owner.index("</table>")]
    assert "<thead>" in owner and "<tbody>" in owner
    # A non-zero critical/high cell carries the "hot" class; a zero carries "z".
    assert 'class="hot"' in owner
    assert 'class="z"' in owner


def test_start_with_is_a_title_not_a_severity_word() -> None:
    html = _html("executive_summary")
    owner = html[html.index('class="owner-table"') :]
    owner = owner[: owner.index("</table>")]
    assert "Start with" in owner
    # The top owner's top finding is the critical; its title (not "critical") shows.
    assert "SPF record missing allows email spoofing" in owner


def test_header_tables_are_wrapped_in_thead() -> None:
    # Full report carries the weakness-summary and affected-asset tables.
    html = _html("full_report")
    # No header row may sit directly inside a <table> without a <thead> — every "<th"
    # that opens a column header lives inside a thead group.
    assert "<table><tr><th" not in html
    assert '<table class="assets"><tr><th' not in html
    assert '<table class="wsummary"><tr><th' not in html
