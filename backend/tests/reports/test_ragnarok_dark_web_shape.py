"""F3-E1 — the dark-web block consumes the production ``DarkWebReport.to_summary_dict``
shape (status + observations + counts_by_*), not just the legacy fixture shape, and a
not-monitored status collapses the block to ``null`` (section omitted, KPI "Not
monitored") rather than a fabricated 0.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from src.api.schemas import Finding
from src.intel.dark_web.contracts import (
    DarkWebObservation,
    DarkWebReport,
    DarkWebReportStatus,
    DarkWebSeverity,
    ExposureType,
    SelectorKind,
    SourceNetwork,
)
from src.reports.generators import ReportData, ReportSummary
from src.reports.ragnarok_sections import build_sections
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _report(status: DarkWebReportStatus, *, observations: list[DarkWebObservation]) -> dict:
    return DarkWebReport(
        target="x.test",
        status=status,
        selectors_count=3,
        observations=observations,
    ).to_summary_dict()


def _obs() -> DarkWebObservation:
    return DarkWebObservation(
        selector_kind=SelectorKind.EMAIL,
        source_network=SourceNetwork.BREACH_DB,
        exposure_type=ExposureType.CREDENTIAL,
        severity=DarkWebSeverity.HIGH,
        redacted_summary="a***y@x.test seen in a combo list",
        observed_at=datetime(2026, 1, 2, tzinfo=UTC),
    )


def _data(dwm: dict | None) -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=0, high=1, medium=0, low=0, info=0),
        findings=[Finding(finding_id="f1", severity="high", title="A finding", description="d")],
        technologies=[],
        dark_web_monitoring=dwm,
    )


def test_production_present_shape_renders_from_observations() -> None:
    dwm = _report(DarkWebReportStatus.PRESENT, observations=[_obs(), _obs()])
    doc = build_ragnarok_json(_data(dwm), tier="valhalla")
    dw = doc["darkWeb"]
    assert dw is not None
    assert dw["summary"]["accounts"] == 2  # observation_count, not a fixture field
    assert len(dw["exposures"]) == 2
    # Section renders in the Full Report.
    titles = [s.title for s in build_sections(doc, "valhalla", "full_report")]
    assert "Dark-Web Exposures" in titles


@pytest.mark.parametrize(
    "status",
    [
        DarkWebReportStatus.DISABLED,
        DarkWebReportStatus.NOT_ENTITLED,
        DarkWebReportStatus.NOT_COLLECTED,
    ],
)
def test_not_monitored_status_yields_null(status: DarkWebReportStatus) -> None:
    dwm = _report(status, observations=[])
    doc = build_ragnarok_json(_data(dwm), tier="valhalla")
    assert doc["darkWeb"] is None  # never a fabricated 0
    titles = [s.title for s in build_sections(doc, "valhalla", "full_report")]
    assert "Dark-Web Exposures" not in titles


def test_ran_empty_renders_zero_not_null() -> None:
    # Monitored but nothing found → the section renders with a real 0, distinct from
    # "not monitored".
    dwm = _report(DarkWebReportStatus.RAN_EMPTY, observations=[])
    doc = build_ragnarok_json(_data(dwm), tier="valhalla")
    dw = doc["darkWeb"]
    assert dw is not None
    assert dw["status"] == "ran_empty"
    assert dw["summary"]["accounts"] == 0
    assert dw["exposures"] == []


def test_production_carries_no_plaintext_secret_at_any_tier() -> None:
    dwm = _report(DarkWebReportStatus.PRESENT, observations=[_obs()])
    for tier_str in ("asgard", "valhalla"):
        doc = build_ragnarok_json(_data(dwm), tier=tier_str)
        for e in doc["darkWeb"]["exposures"]:
            # The production contract stores no plaintext secret — only a redacted
            # summary — so the secret column is never populated from it.
            assert e["secret"] is None, tier_str


def test_legacy_fixture_shape_still_accepted() -> None:
    dwm = {
        "monitored": True,
        "query": "x.test",
        "summary": {"accounts": 1, "sources": 1, "plaintext": 0, "hashed": 1},
        "exposures": [
            {
                "id": "DW-1",
                "identity": "a@x.test",
                "source": "combo",
                "secretKind": "hashed",
                "severity": "high",
            }
        ],
    }
    doc = build_ragnarok_json(classify_for_tier(_data(dwm), ReportTier.VALHALLA), tier="valhalla")
    assert doc["darkWeb"] is not None
    assert doc["darkWeb"]["summary"]["hashed"] == 1
    assert len(doc["darkWeb"]["exposures"]) == 1
