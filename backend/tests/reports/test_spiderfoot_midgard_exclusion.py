"""§A4: SpiderFoot (passive OSINT) findings never reach the free Midgard tier.

Fail-closed by source tool in tier_classifier._project_midgard. Lives under
tests/reports/ (offline allowlist) so it runs in default ``pytest -q``.
"""
from __future__ import annotations

from src.api.schemas import Finding, ReportSummary
from src.reports.generators import ReportData
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _summary() -> ReportSummary:
    return ReportSummary(
        critical=0, high=0, medium=0, low=0, info=0,
        technologies=[], sslIssues=0, headerIssues=0, leaksFound=False,
    )


def _finding(fid: str, tool_name: str) -> Finding:
    return Finding(
        finding_id=fid,
        severity="low",
        title=f"finding from {tool_name}",
        description=f"a {tool_name} finding",
        tool_name=tool_name,
    )


def _data() -> ReportData:
    return ReportData(
        report_id="r-1",
        target="https://acme.test",
        summary=_summary(),
        findings=[_finding("f-sf", "spiderfoot"), _finding("f-nuclei", "nuclei")],
        technologies=[],
    )


def test_midgard_drops_spiderfoot_findings() -> None:
    out = classify_for_tier(_data(), ReportTier.MIDGARD)
    tool_names = {getattr(f, "tool_name", "") for f in out.findings}
    assert "spiderfoot" not in tool_names
    assert "nuclei" in tool_names


def test_asgard_keeps_spiderfoot_findings() -> None:
    out = classify_for_tier(_data(), ReportTier.ASGARD)
    tool_names = {getattr(f, "tool_name", "") for f in out.findings}
    assert "spiderfoot" in tool_names


def test_midgard_projection_does_not_mutate_input() -> None:
    data = _data()
    classify_for_tier(data, ReportTier.MIDGARD)
    assert len(data.findings) == 2  # original untouched
