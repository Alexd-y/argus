"""F4.5 — Executive Summary block.

The summary opens with a 3×3 meta grid (Started · Completed · Duration / Initiated by
· For client · Domain / Hosts assessed · Scan ID · Report date), four borderless
lavender KPI tiles (icon + 19pt number + sentence-case label; red only when > 0), and
an exposure block: the §4.4 paragraphs on the left under a "Overall Exposure Level:
{Level}" heading, a 240° gradient dial (#393a84 → #a855f7 → #b91c1c) on the right.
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
        scan_id="scan-7f3c",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            Finding(
                finding_id="c1",
                severity="critical",
                title="Remote code execution",
                description="x",
                recommendation="Fix.",
                cwe="CWE-94",
                cvss=9.0,
                affected_endpoint="https://api.svalbard.ca/c1",
            ),
        ],
        technologies=[],
    )


_CTX = {
    "domain": "svalbard.ca",
    "clientName": "Svalbard Research Ltd",
    "initiatedBy": "Svalbard Security",
    "startedAt": "2026-11-28T10:17:33Z",
    "completedAt": "2026-11-28T14:02:00Z",
    "durationSeconds": 13467,  # 3h 44m 27s
    "hostsAssessed": 12,
    "scanId": "scan-7f3c",
}


def _html() -> str:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    return render_document_html(
        projected, tier="valhalla", document="executive_summary", context=_CTX
    )


def test_meta_grid_has_all_nine_labels() -> None:
    html = _html()
    for label in (
        "Started",
        "Completed",
        "Duration",
        "Initiated by",
        "For client",
        "Domain",
        "Hosts assessed",
        "Scan ID",
        "Report date",
    ):
        assert f">{label}</div>" in html, label


def test_meta_grid_formats_duration_and_dates() -> None:
    html = _html()
    assert "3h 44m 27s" in html  # durationSeconds -> Hh Mm Ss
    assert "Nov 28, 2026, 2:02 PM UTC" in html  # Completed
    assert "28 November 2026" in html  # Report date (long form)


def test_domain_and_scan_id_are_mono_700() -> None:
    html = _html()
    # Exactly the Domain and Scan ID values carry the mono700 class.
    assert html.count('class="v mono700"') == 2
    assert "scan-7f3c" in html
    assert "Svalbard Research Ltd" in html  # For client


def test_kpi_tiles_are_borderless_lavender_with_icons_and_sentence_case() -> None:
    html = _html()
    assert "background:#f4f1fb" in html  # borderless lavender tile
    assert 'class="ico"' in html  # each tile has an icon
    assert "Critical + high" in html  # sentence case, not "Critical + High"
    assert "Assets assessed" in html
    assert "Exposed identities" in html


def test_exposure_block_has_heading_and_gradient_dial() -> None:
    html = _html()
    assert "Overall Exposure Level:" in html  # heading (title case label follows)
    # 240° gradient dial with the reference stops.
    assert 'id="rgnGauge"' in html
    assert "#393a84" in html
    assert "#a855f7" in html
    assert "#b91c1c" in html
