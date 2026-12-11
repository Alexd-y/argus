"""findings.csv flat export (§4.3) — columns, BOM, injection neutralisation, leak gating."""

from __future__ import annotations

import csv
import io

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_csv import CSV_COLUMNS, render_findings_csv
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=1, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="Critical RDP exposed to the internet",
                description="Paid detail. " * 10,
                recommendation="Close the port.",
                cwe="CWE-16",
                cvss=9.1,
            ),
            Finding(
                finding_id="idm",
                severity="medium",
                title="=cmd|' /c calc'!A1",  # CSV-injection attempt in the title
                description="Medium detail.",
                cwe="CWE-200",
            ),
        ],
        technologies=[],
    )


def _parse(csv_text: str) -> tuple[list[str], list[dict[str, str]]]:
    assert csv_text.startswith("﻿"), "UTF-8 BOM required"
    body = csv_text[1:]
    reader = csv.reader(io.StringIO(body))
    rows = list(reader)
    header = rows[0]
    data_rows = [dict(zip(header, r, strict=False)) for r in rows[1:]]
    return header, data_rows


def test_header_matches_spec() -> None:
    text = render_findings_csv(classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla")
    header, _ = _parse(text)
    assert header == list(CSV_COLUMNS)


def test_one_row_per_finding_and_crlf() -> None:
    text = render_findings_csv(classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla")
    assert "\r\n" in text  # RFC 4180 terminator
    _, rows = _parse(text)
    assert len(rows) == 2


def test_csv_injection_neutralised() -> None:
    text = render_findings_csv(classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla")
    _, rows = _parse(text)
    bad = [r for r in rows if r["title"].lstrip("'").startswith("=cmd")]
    assert bad, rows
    assert bad[0]["title"].startswith("'="), "formula lead char must be prefixed with '"


def test_neutralize_handles_whitespace_and_control_leads() -> None:
    from src.reports.renderers.ragnarok_csv import _neutralize

    assert _neutralize("=1+1").startswith("'=")
    assert _neutralize("   =1+1").startswith("'")  # leading spaces then formula
    assert _neutralize("\t=cmd").startswith("'")  # tab lead
    assert _neutralize("\r=cmd").startswith("'")  # CR lead
    assert _neutralize("safe value") == "safe value"


def test_midgard_locked_rows_have_empty_paid_columns() -> None:
    text = render_findings_csv(classify_for_tier(_data(), ReportTier.MIDGARD), tier="midgard")
    _, rows = _parse(text)
    locked = [r for r in rows if r["locked"] == "true"]
    assert locked, "expected at least one locked row in Midgard"
    for r in locked:
        assert r["solution"] == ""
        assert r["validation"] == ""
        assert r["summary"] == ""
        assert r["weakness_id"].startswith("RGN-")  # header essentials survive


def test_asgard_short_rows_have_no_solution() -> None:
    text = render_findings_csv(classify_for_tier(_data(), ReportTier.ASGARD), tier="asgard")
    _, rows = _parse(text)
    med = [r for r in rows if r["severity"] == "medium"]
    assert med
    assert med[0]["solution"] == ""  # medium is "short" in Asgard — no fix
    assert med[0]["iso27001"]  # compliance mapping present at Asgard
    # EXP-CSV-16 — a short row is flagged locked=true (its paid columns are gated),
    # never locked=false, and carries the three-state visibility label.
    assert med[0]["visibility"] == "short"
    assert med[0]["locked"] == "true"


def test_visibility_column_and_owner_on_every_row() -> None:
    """EXP-CSV-16 — every row carries a visibility label and an owner (owner is not a
    paid column), and the full teaser row is visibility=full / locked=false."""
    text = render_findings_csv(classify_for_tier(_data(), ReportTier.MIDGARD), tier="midgard")
    header, rows = _parse(text)
    assert "visibility" in header
    assert all(r["visibility"] in {"full", "short", "locked"} for r in rows)
    assert all(r["owner"] for r in rows), "owner must be present on every row (not paid)"
    full = [r for r in rows if r["visibility"] == "full"]
    assert len(full) == 1 and full[0]["locked"] == "false"
