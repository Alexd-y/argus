"""Ragnarøk HTML documents (§2/§3) — render all docs×tiers, self-contained, no leak."""

from __future__ import annotations

import pytest
from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_DOCS = ("fix_actions", "executive_summary", "full_report")
_TIERS = {"midgard": ReportTier.MIDGARD, "asgard": ReportTier.ASGARD, "valhalla": ReportTier.VALHALLA}


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="Critical RDP exposed to the internet",
                description="Paid detail. " * 8,
                recommendation="Close the port.",
                cwe="CWE-16",
                cvss=9.1,
                raw_request="GET /SENTINEL-RAW HTTP/1.1",
                verification_command="curl --SENTINEL-VERIFY x",
                reproducible_steps="1. SENTINEL-STEP",
            ),
            Finding(finding_id="idh", severity="high", title="High missing CSP", description="d", cwe="CWE-693"),
            Finding(finding_id="idm", severity="medium", title="Medium verbose errors", description="d", cwe="CWE-200"),
        ],
        technologies=[],
        dark_web_monitoring={
            "monitored": True,
            "query": "x.test",
            "summary": {"accounts": 1, "sources": 1, "plaintext": 1, "hashed": 0},
            "exposures": [
                {"id": "DW-1", "identity": "a@x.test", "source": "combo", "secretKind": "plaintext", "secret": "Sup3rSecret23", "severity": "critical"}
            ],
        },
    )


@pytest.mark.parametrize("tier_str,rt", list(_TIERS.items()))
@pytest.mark.parametrize("document", _DOCS)
def test_renders_every_doc_and_tier(tier_str: str, rt: ReportTier, document: str) -> None:
    html = render_document_html(classify_for_tier(_data(), rt), tier=tier_str, document=document)
    assert html.startswith("<!DOCTYPE html>")
    assert "External Security Assessment" in html
    # Brand product on the cover/footer comes from settings (F1.6); the all-caps
    # look is presentational CSS, so the source text is the mixed-case product.
    assert "Ragnarøk" in html
    # tier badge visible on the cover
    assert {"midgard": "Overview", "asgard": "Continuous", "valhalla": "Full Surface"}[tier_str] in html
    # self-contained: no external script/stylesheet references
    assert "<script" not in html
    assert "rel=\"stylesheet\"" not in html and "<link" not in html


def test_no_raw_proof_leak_below_valhalla() -> None:
    for tier_str, rt in (("midgard", ReportTier.MIDGARD), ("asgard", ReportTier.ASGARD)):
        for document in _DOCS:
            html = render_document_html(classify_for_tier(_data(), rt), tier=tier_str, document=document)
            for sentinel in ("SENTINEL-RAW", "SENTINEL-VERIFY", "SENTINEL-STEP"):
                assert sentinel not in html, f"{sentinel} leaked into {tier_str}/{document}"
    vhtml = render_document_html(classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", document="full_report")
    assert "SENTINEL-RAW" in vhtml


def test_midgard_locked_cards_and_no_compliance() -> None:
    html = render_document_html(classify_for_tier(_data(), ReportTier.MIDGARD), tier="midgard", document="fix_actions")
    # F4.11 — Overview Fix Actions is compact locked tables (not a locked card each) plus
    # the document upgrade panel; the paid Compliance section stays gated out.
    assert 'class="locktable"' in html  # per-severity locked tables
    assert "Upgrade to Continuous" in html  # upgrade panel CTA
    assert "Compliance Relevance" not in html  # paid section gated out


def test_asgard_plaintext_secret_redacted_in_html() -> None:
    html = render_document_html(classify_for_tier(_data(), ReportTier.ASGARD), tier="asgard", document="full_report")
    assert "Sup3rSecret23" not in html
    assert "Dark-Web Exposures" in html


def test_reference_link_scheme_is_allowlisted() -> None:
    from src.reports.renderers.ragnarok_html import _ref_html

    ok = _ref_html({"title": "NIST", "url": "https://csrc.nist.gov/x"})
    assert ok.startswith('<a href="https://csrc.nist.gov/x"') and "noopener" in ok
    bad = _ref_html({"title": "evil", "url": "javascript:alert(1)"})
    assert "<a " not in bad and "javascript" not in bad
    assert bad == "evil"
