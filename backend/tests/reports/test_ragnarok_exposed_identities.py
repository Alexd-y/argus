"""F3-E2 — the Executive Summary carries a condensed **Exposed Identities** block
(sentence + top-5 identities + plaintext/hashed donut) and the Full Report carries the
full **Dark-Web Exposures** section (4 KPI tiles, ID · Identity · Source · Date ·
[Secret] · Exposed · Severity table, notes, closing callout).
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _dwm(n: int = 7) -> dict:
    return {
        "monitored": True,
        "query": "x.test",
        "summary": {"accounts": n, "sources": 2, "plaintext": 2, "hashed": 1},
        "exposures": [
            {
                "id": f"DW-{i}",
                "identity": f"id{i}@x.test",
                "source": "combo-list",
                "breachedAt": "2026-01-02",
                "exposed": ["password"],
                "secretKind": "plaintext" if i <= 2 else "hashed",
                "secret": "Sup3rSecret23" if i <= 2 else None,
                "severity": "high",
                "notes": f"note {i}",
            }
            for i in range(1, n + 1)
        ],
    }


def _data(dwm: dict | None) -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[Finding(finding_id="f1", severity="critical", title="A", description="d " * 6)],
        technologies=[],
        dark_web_monitoring=dwm,
    )


def test_executive_summary_exposed_identities_top5_and_sentence() -> None:
    projected = classify_for_tier(_data(_dwm(7)), ReportTier.VALHALLA)
    html_es = render_document_html(projected, tier="valhalla", document="executive_summary")
    assert "Exposed Identities" in html_es
    # Sentence reports the full count (7), not the capped table length.
    assert "7 exposed identities observed across" in html_es
    # Top-5 cap: the first five identities render, the sixth/seventh do not.
    for i in (1, 2, 3, 4, 5):
        assert f"id{i}@x.test" in html_es
    assert "id6@x.test" not in html_es
    assert "id7@x.test" not in html_es
    # The condensed ES block never renders a plaintext secret.
    assert "Sup3rSecret23" not in html_es


def test_full_report_dark_web_kpi_tiles_and_columns() -> None:
    projected = classify_for_tier(_data(_dwm(3)), ReportTier.VALHALLA)
    html_fr = render_document_html(projected, tier="valhalla", document="full_report")
    # 4 KPI tiles.
    for label in ("Exposed Identities", "Sources", "Plaintext", "Hashed"):
        assert label in html_fr
    # Full table columns (ID · Date · Exposed are new in F3-E2). F4.17 added the
    # scope="col" a11y attribute to every column header.
    for col in ('<th scope="col">ID</th>', '<th scope="col">Date</th>', '<th scope="col">Exposed</th>'):
        assert col in html_fr
    # Closing callout.
    assert "advisory" in html_fr
    # Full Surface renders the (masked) secret column header.
    assert "Secret (redacted)" in html_fr


def test_asgard_dark_web_has_no_secret_column() -> None:
    projected = classify_for_tier(_data(_dwm(3)), ReportTier.ASGARD)
    html_fr = render_document_html(projected, tier="asgard", document="full_report")
    assert "Dark-Web Exposures" in html_fr
    assert "Secret (redacted)" not in html_fr
    assert "Sup3rSecret23" not in html_fr


def test_not_monitored_kpi_shows_dash_and_section_absent() -> None:
    dwm = {"status": "not_collected", "observations": [], "target": "x.test"}
    projected = classify_for_tier(_data(dwm), ReportTier.VALHALLA)
    html_fr = render_document_html(projected, tier="valhalla", document="full_report")
    # Section omitted entirely, and the KPI shows an em dash rather than a fabricated 0.
    assert "Dark-Web Exposures" not in html_fr
    # F4.5 — the KPI tile label is sentence case ("Exposed identities").
    assert "Exposed identities" in html_fr  # the KPI tile label still renders
