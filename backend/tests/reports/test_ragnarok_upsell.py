"""F3.9 — Upgrade block.

Overview → "Upgrade to Continuous", Continuous → "Upgrade to Full Surface", nothing on
Full Surface. A lavender panel with 3–4 bullets from a backend constant mirroring
``Frontend/src/lib/scan-tiers.ts`` and a CTA linking to ``ctx.pricingUrl``. It closes the
Executive Summary, follows the locked/short list in Fix Actions, and is the last Full
Report section (also rendered in the MD mirror). The Overview block states the Continuous
rescan cadence (4 scans per month).
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.ragnarok_sections import (
    KIND_FIX_ACTIONS,
    KIND_UPSELL,
    build_sections,
)
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_PRICING = "https://svalbard.example/pricing"
_TIERS = (
    ("midgard", ReportTier.MIDGARD),
    ("asgard", ReportTier.ASGARD),
    ("valhalla", ReportTier.VALHALLA),
)


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="Remote code execution",
                description="Paid detail. " * 6,
                recommendation="Patch.",
                cwe="CWE-94",
                cvss=9.6,
                affected_endpoint="https://api.svalbard.ca/x",
            ),
            Finding(
                finding_id="idh",
                severity="high",
                title="Missing CSP header",
                description="Paid detail. " * 6,
                recommendation="Set CSP.",
                cwe="CWE-693",
                cvss=5.1,
                affected_endpoint="https://www.svalbard.ca/",
            ),
            Finding(
                finding_id="idm",
                severity="medium",
                title="Verbose error messages",
                description="Paid detail. " * 6,
                recommendation="Suppress.",
                cwe="CWE-209",
                cvss=4.0,
                affected_endpoint="https://www.svalbard.ca/err",
            ),
        ],
        technologies=[],
    )


def _ctx() -> dict:
    return {"domain": "svalbard.ca", "pricingUrl": _PRICING}


def _doc(tier_str: str, rt: ReportTier) -> dict:
    return build_ragnarok_json(classify_for_tier(_data(), rt), tier=tier_str, context=_ctx())


# ---------------------------------------------------------------------------
# doc["upsell"]
# ---------------------------------------------------------------------------


def test_upsell_present_below_full_surface_only() -> None:
    assert _doc("midgard", ReportTier.MIDGARD)["upsell"]["nextTier"] == "Continuous"
    assert _doc("asgard", ReportTier.ASGARD)["upsell"]["nextTier"] == "Full Surface"
    assert _doc("valhalla", ReportTier.VALHALLA)["upsell"] is None


def test_overview_upsell_states_rescan_cadence() -> None:
    upsell = _doc("midgard", ReportTier.MIDGARD)["upsell"]
    bullets = " ".join(upsell["bullets"]).lower()
    assert "4 times a month" in bullets  # the Continuous rescan cadence
    assert 3 <= len(upsell["bullets"]) <= 4
    assert upsell["title"] == "Upgrade to Continuous"


def test_continuous_upsell_targets_full_surface() -> None:
    upsell = _doc("asgard", ReportTier.ASGARD)["upsell"]
    bullets = " ".join(upsell["bullets"]).lower()
    assert "subdomain" in bullets
    assert "step-by-step" in bullets
    assert 3 <= len(upsell["bullets"]) <= 4


# ---------------------------------------------------------------------------
# Section wiring
# ---------------------------------------------------------------------------


def test_upsell_section_in_all_three_documents_below_full_surface() -> None:
    for tier_str, rt in (("midgard", ReportTier.MIDGARD), ("asgard", ReportTier.ASGARD)):
        doc = _doc(tier_str, rt)
        for document in ("executive_summary", "fix_actions", "full_report"):
            kinds = [s.kind for s in build_sections(doc, tier_str, document)]
            assert KIND_UPSELL in kinds, (tier_str, document)


def test_no_upsell_section_on_full_surface() -> None:
    doc = _doc("valhalla", ReportTier.VALHALLA)
    for document in ("executive_summary", "fix_actions", "full_report"):
        kinds = [s.kind for s in build_sections(doc, "valhalla", document)]
        assert KIND_UPSELL not in kinds, document


def test_upsell_follows_fix_actions_cards() -> None:
    doc = _doc("midgard", ReportTier.MIDGARD)
    kinds = [s.kind for s in build_sections(doc, "midgard", "fix_actions")]
    assert kinds.index(KIND_UPSELL) > kinds.index(KIND_FIX_ACTIONS)


def test_upsell_precedes_methodology_in_full_report() -> None:
    from src.reports.ragnarok_sections import KIND_METHODOLOGY

    doc = _doc("midgard", ReportTier.MIDGARD)
    sections = build_sections(doc, "midgard", "full_report")
    kinds = [s.kind for s in sections]
    # §F3.9/F3.10 — the upgrade block sits directly before the Methodology appendix,
    # which is the final Full Report section.
    assert kinds[-1] == KIND_METHODOLOGY
    assert kinds.index(KIND_UPSELL) < kinds.index(KIND_METHODOLOGY)
    # Numbered consecutively 1..n with no gap.
    numbers = [int(s.number) for s in sections]
    assert numbers == list(range(1, len(sections) + 1))


# ---------------------------------------------------------------------------
# Rendering (HTML + MD)
# ---------------------------------------------------------------------------


def test_upsell_rendered_in_html_documents() -> None:
    projected = classify_for_tier(_data(), ReportTier.MIDGARD)
    for document in ("executive_summary", "fix_actions", "full_report"):
        html = render_document_html(projected, tier="midgard", document=document, context=_ctx())
        assert "Upgrade to Continuous" in html, document
        assert "4 times a month" in html, document
        # CTA is a real link to the pricing page.
        assert f'href="{_PRICING}"' in html, document


def test_upsell_rendered_in_markdown_mirror() -> None:
    projected = classify_for_tier(_data(), ReportTier.MIDGARD)
    md = render_markdown(projected, tier="midgard", context=_ctx())
    assert "Upgrade to Continuous" in md
    assert "4 times a month" in md
    assert f"]({_PRICING})" in md  # markdown link to pricing


def test_no_upsell_in_full_surface_render() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html = render_document_html(projected, tier="valhalla", document="full_report", context=_ctx())
    md = render_markdown(projected, tier="valhalla", context=_ctx())
    for blob in (html, md):
        assert "Upgrade to Continuous" not in blob
        assert "Upgrade to Full Surface" not in blob


def test_upsell_cta_degrades_without_pricing_url() -> None:
    # No pricingUrl → the CTA is plain text, never a dangling/empty link.
    projected = classify_for_tier(_data(), ReportTier.MIDGARD)
    ctx = {"domain": "svalbard.ca"}
    html = render_document_html(projected, tier="midgard", document="full_report", context=ctx)
    md = render_markdown(projected, tier="midgard", context=ctx)
    assert "Upgrade to Continuous" in html
    assert 'href=""' not in html
    assert "]()" not in md
