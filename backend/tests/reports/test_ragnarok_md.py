"""Markdown export (§4.3) — GFM tables, text severity, no HTML, section gating, no leak."""

from __future__ import annotations

import re

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_md import render_markdown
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
                description="A detailed paid description. <script>alert(1)</script>",
                recommendation="Close the port.",
                cwe="CWE-16",
                cvss=9.1,
                raw_request="GET /SENTINEL-RAW HTTP/1.1",
                verification_command="curl --SENTINEL-VERIFY x",
                reproducible_steps="1. SENTINEL-STEP one",
            ),
            Finding(
                finding_id="idm",
                severity="medium",
                title="Medium verbose errors",
                description="Medium detail.",
                cwe="CWE-200",
            ),
        ],
        technologies=[],
    )


def _md(tier_str: str, rt: ReportTier) -> str:
    return render_markdown(classify_for_tier(_data(), rt), tier=tier_str)


def test_no_html_and_gfm_tables() -> None:
    md = _md("valhalla", ReportTier.VALHALLA)
    assert "<script" not in md and "<div" not in md
    assert "&lt;script&gt;" in md  # angle brackets escaped, not raw
    assert "| --- |" in md or "| --- | ---: |" in md  # GFM table rules present


def test_text_severity_format() -> None:
    md = _md("valhalla", ReportTier.VALHALLA)
    assert re.search(r"\*\*CRITICAL 9\.\d\*\*", md)


def test_midgard_locked_upsell_and_section_gating() -> None:
    md = _md("midgard", ReportTier.MIDGARD)
    assert "## 3. Compliance Relevance" not in md  # paid section absent
    assert re.search(r"_Available in Continuous:", md)  # locked upsell line


def test_asgard_has_compliance_section() -> None:
    md = _md("asgard", ReportTier.ASGARD)
    assert "## 3. Compliance Relevance" in md


def test_no_raw_proof_leak_below_valhalla() -> None:
    for tier_str, rt in (("midgard", ReportTier.MIDGARD), ("asgard", ReportTier.ASGARD)):
        md = _md(tier_str, rt)
        for sentinel in ("SENTINEL-RAW", "SENTINEL-VERIFY", "SENTINEL-STEP"):
            assert sentinel not in md, f"{sentinel} leaked into {tier_str} markdown"
    vmd = _md("valhalla", ReportTier.VALHALLA)
    assert "SENTINEL-RAW" in vmd


def test_code_fence_longer_than_content_backticks() -> None:
    from src.reports.renderers.ragnarok_md import _code_fence

    assert _code_fence("no backticks") == "```"
    assert _code_fence("a ``` b") == "````"  # strictly longer than the 3-run
    assert _code_fence("x ````` y") == "``````"


def test_safe_url_rejects_dangerous_schemes() -> None:
    from src.reports.renderers.ragnarok_md import _ref_md, _safe_url

    assert _safe_url("javascript:alert(1)") is None
    assert _safe_url("data:text/html,x") is None
    assert _safe_url("https://example.com/a b") is None  # whitespace rejected outright
    assert _safe_url("https://example.com/path?q=1") == "https://example.com/path?q=1"
    assert _safe_url("https://example.com/\x00evil") is None  # control char rejected
    # a dangerous reference degrades to escaped plain text (no link target emitted).
    out = _ref_md({"title": "evil]injection", "url": "javascript:alert(1)"})
    assert "](" not in out and "javascript" not in out
    assert "\\]" in out  # inline metachar in the title is escaped
