"""Cross-format parity (PROMPT-ragnarok-report-suite §6.5).

The set of weakness IDs and the severity counts must be identical across the
*complete* representations of a tier — JSON, Markdown, CSV, the Full Report HTML
and the Fix Actions HTML (one card per finding). The Executive Summary is, by
design (§3), a top-weaknesses subset, so its IDs must be a SUBSET of the full
set, never a superset. One projection feeds all renderers, so any divergence is
a renderer dropping or inventing findings.
"""

from __future__ import annotations

import csv as _csv
import html as _html
import io as _io
import json as _json
import re
from collections import Counter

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
        "html:full_report": render_document_html(
            projected, tier=tier, document="full_report", context=ctx
        ),
        "html:fix_actions": render_document_html(
            projected, tier=tier, document="fix_actions", context=ctx
        ),
        "html:executive_summary": render_document_html(
            projected, tier=tier, document="executive_summary", context=ctx
        ),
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
    assert len(csv_rows) == len(
        doc["findings"]
    ), f"{tier} CSV row count {len(csv_rows)} != finding count {len(doc['findings'])}"


_SEV_ORDER = ("critical", "high", "medium", "low", "info")


def _nonzero(counter: dict[str, int]) -> dict[str, int]:
    return {k: v for k, v in counter.items() if v}


def _csv_severity_counter(csv_blob: str) -> dict[str, int]:
    rows = list(_csv.reader(_io.StringIO(csv_blob.lstrip("﻿"))))
    header = rows[0]
    idx = header.index("severity")
    ctr: Counter[str] = Counter()
    for row in rows[1:]:
        if row and len(row) > idx:
            ctr[row[idx]] += 1
    return dict(ctr)


def _md_severity_counter(md_blob: str) -> dict[str, int]:
    # The 1.2 severity table emits two-cell rows: ``| Critical | 1 |``.
    ctr: dict[str, int] = {}
    for sev in _SEV_ORDER:
        m = re.search(rf"^\|\s*{sev.title()}\s*\|\s*(\d+)\s*\|\s*$", md_blob, re.M | re.I)
        if m:
            ctr[sev] = int(m.group(1))
    return _nonzero(ctr)


def _html_severity_counter(html_blob: str) -> dict[str, int]:
    # The Executive Summary donut legend emits ``>Critical — 1<`` rows.
    text = _html.unescape(html_blob)
    ctr: dict[str, int] = {}
    for sev in _SEV_ORDER:
        m = re.search(rf">{sev.title()}\s*—\s*(\d+)<", text, re.I)
        if m:
            ctr[sev] = int(m.group(1))
    return _nonzero(ctr)


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_severity_counter_parity_across_formats(tier: str) -> None:
    """F5 'Done when': Counter(severity) from the CSV, the MD severity table,
    summary.bySeverity in JSON and the HTML donut legend are equal for each tier."""
    rendered = _render(tier)
    doc = _json.loads(rendered["json"])
    json_ctr = _nonzero({k: int(v) for k, v in doc["summary"]["bySeverity"].items()})
    assert json_ctr, f"{tier}: JSON reports no findings"
    assert (
        _csv_severity_counter(rendered["csv"]) == json_ctr
    ), f"{tier}: CSV severity counts diverge"
    assert _md_severity_counter(rendered["md"]) == json_ctr, f"{tier}: MD severity table diverges"
    assert (
        _html_severity_counter(rendered["html:full_report"]) == json_ctr
    ), f"{tier}: HTML donut legend diverges"


_HEADING_NUM = re.compile(r"^(\d+(?:\.\d+)*)\.?\s*(.*)$")


def _numbered_headings(text: str, *, html_src: bool) -> list[tuple[str, str]]:
    """Ordered (section-number, title) pairs for the numbered structural headings."""
    if html_src:
        raw = [
            (int(lvl), _html.unescape(re.sub(r"<[^>]+>", "", body)))
            for lvl, body in re.findall(r"<h([1-6])[^>]*>(.*?)</h\1>", text, re.S)
        ]
    else:
        raw = [(len(h), body) for h, body in re.findall(r"^(#{1,6})\s+(.*)$", text, re.M)]
    out: list[tuple[str, str]] = []
    for _lvl, body in raw:
        t = re.sub(r"\s+", " ", re.sub(r"\*\*", "", body)).strip()
        m = _HEADING_NUM.match(t)
        if m and m.group(2):  # only headings that carry a dotted section number
            out.append((m.group(1), m.group(2).strip()))
    return out


_VALIDATION_SENTINEL = "VALIDATE-SENTINEL-confirm-the-fix-holds"


def _validation_report() -> ReportData:
    return ReportData(
        report_id="r-val",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="Administrative interface exposed",
                description="Paid detail of the exposure. " * 4,
                cwe="CWE-306",
                cvss=9.9,
                recommendation="Require authentication.",
                acceptance_criteria=_VALIDATION_SENTINEL,
                affected_endpoint="https://x.test/admin",
            )
        ],
        technologies=[],
    )


def test_validation_present_in_every_full_surface_format() -> None:
    """EXP-VAL-24 — 'How to validate the fix' reaches JSON, MD, CSV, Fix Actions and
    Full Report HTML for a Full Surface (valhalla) finding, and NO format below it."""
    for tier, present in (("valhalla", True), ("asgard", False), ("midgard", False)):
        projected = classify_for_tier(_validation_report(), _TIERS[tier])
        ctx = {"domain": "x.test"}
        blobs = {
            "json": render_ragnarok_json_str(projected, tier=tier, context=ctx),
            "md": render_markdown(projected, tier=tier, context=ctx),
            "csv": render_findings_csv(projected, tier=tier, context=ctx),
            "fix_actions": render_document_html(
                projected, tier=tier, document="fix_actions", context=ctx
            ),
            "full_report": render_document_html(
                projected, tier=tier, document="full_report", context=ctx
            ),
        }
        for fmt, blob in blobs.items():
            assert (
                _VALIDATION_SENTINEL in blob
            ) is present, f"{tier}/{fmt}: validation presence {_VALIDATION_SENTINEL in blob}, expected {present}"


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_md_and_html_heading_sequences_equal(tier: str) -> None:
    """F5 'Done when' / EXP-MD-13: the ordered (number, title) heading sequence of
    the Markdown export equals that of the Full Report HTML for each tier."""
    rendered = _render(tier)
    md_headings = _numbered_headings(rendered["md"], html_src=False)
    html_headings = _numbered_headings(rendered["html:full_report"], html_src=True)
    assert md_headings, f"{tier}: no numbered headings extracted from MD"
    assert (
        md_headings == html_headings
    ), f"{tier} heading sequence diverges:\n  MD  ={md_headings}\n  HTML={html_headings}"
