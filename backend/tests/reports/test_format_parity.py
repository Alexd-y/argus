"""Cross-format parity (PROMPT-ragnarok-report-suite §6.5).

The set of weakness IDs and the severity counts must be identical across the
*complete* representations of a tier — JSON, Markdown, CSV, the Full Report HTML
and the Fix Actions HTML (one card per finding). The Executive Summary is, by
design (§3), a top-weaknesses subset, so its IDs must be a SUBSET of the full
set, never a superset. One projection feeds all renderers, so any divergence is
a renderer dropping or inventing findings.
"""

from __future__ import annotations

import json as _json
import re

import pytest
from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_csv import render_findings_csv
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import render_ragnarok_json_str
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_WEAKNESS_ID = re.compile(r"RGN-[A-Z]+-\d+")

_TIERS = {
    "midgard": ReportTier.MIDGARD,
    "asgard": ReportTier.ASGARD,
    "valhalla": ReportTier.VALHALLA,
}


def _report() -> ReportData:
    sev = ["critical", "high", "high", "medium", "medium", "low", "info"]
    findings = [
        Finding(
            finding_id=f"id-{i}",
            severity=s,
            title=f"{s.title()} weakness number {i} on the host",
            description="Weakness description. " * 3,
            cwe="CWE-16",
            cvss=7.5,
            recommendation="Apply the documented hardening.",
        )
        for i, s in enumerate(sev)
    ]
    return ReportData(
        report_id="r-par",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=2, medium=2, low=1, info=1),
        findings=findings,
        technologies=[],
    )


def _ids(blob: str) -> set[str]:
    return set(_WEAKNESS_ID.findall(blob))


def _render(tier: str) -> dict[str, str]:
    projected = classify_for_tier(_report(), _TIERS[tier])
    ctx = {"domain": "x.test"}
    return {
        "json": render_ragnarok_json_str(projected, tier=tier, context=ctx),
        "md": render_markdown(projected, tier=tier, context=ctx),
        "csv": render_findings_csv(projected, tier=tier, context=ctx),
        "html:full_report": render_document_html(projected, tier=tier, document="full_report", context=ctx),
        "html:fix_actions": render_document_html(projected, tier=tier, document="fix_actions", context=ctx),
        "html:executive_summary": render_document_html(projected, tier=tier, document="executive_summary", context=ctx),
    }


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_weakness_id_set_parity_across_complete_formats(tier: str) -> None:
    rendered = _render(tier)
    complete = ["json", "md", "csv", "html:full_report", "html:fix_actions"]
    id_sets = {fmt: _ids(rendered[fmt]) for fmt in complete}
    reference = id_sets["json"]
    assert reference, f"no weakness IDs rendered for {tier}"
    for fmt, ids in id_sets.items():
        assert ids == reference, (
            f"{tier}/{fmt} weakness IDs diverge from JSON: "
            f"missing={reference - ids} extra={ids - reference}"
        )


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_executive_summary_is_a_subset(tier: str) -> None:
    rendered = _render(tier)
    full = _ids(rendered["json"])
    exec_ids = _ids(rendered["html:executive_summary"])
    assert exec_ids <= full, f"{tier} exec summary invented IDs: {exec_ids - full}"


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_severity_counts_consistent(tier: str) -> None:
    rendered = _render(tier)
    doc = _json.loads(rendered["json"])
    by_sev = doc["summary"]["bySeverity"]
    # Every finding is represented in the JSON regardless of locking (headers
    # survive projection); the severity histogram must total the finding count.
    assert sum(int(v) for v in by_sev.values()) == len(doc["findings"])
    # CSV has exactly one data row per finding (RFC 4180, one row per finding).
    csv_rows = [r for r in rendered["csv"].splitlines() if _WEAKNESS_ID.search(r)]
    assert len(csv_rows) == len(doc["findings"]), (
        f"{tier} CSV row count {len(csv_rows)} != finding count {len(doc['findings'])}"
    )
