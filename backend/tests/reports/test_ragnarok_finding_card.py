"""F4.9 — Full Report finding card.

Critical/high cards open with a lavender callout (one-sentence summary + the
"Remediating this weakness would address N% of critical and high severity findings"
line); medium and below carry a chip row (Risk Score · Confidence · Affected Assets ·
Owner). The pill score is a whole number when integral (9, not 9.0); references are a
bulleted list of bold links with an external-link glyph; the Proof panel names the URL
(never the internal collector/tool); full cards are borderless (hairline between).
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _f(fid, sev, title, cwe, cvss, score_hint=None):
    return Finding(
        finding_id=fid,
        severity=sev,
        title=title,
        description="A detailed paid description of the weakness. " * 3,
        recommendation="Remediate.",
        cwe=cwe,
        cvss=cvss,
        affected_endpoint="https://api.svalbard.ca/" + fid,
        references=[{"title": "CWE Reference", "url": "https://cwe.mitre.org/x"}],
    )


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="scan-card",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            _f("c1", "critical", "Remote code execution", "CWE-94", 9.0),
            _f("h1", "high", "SQL injection", "CWE-89", 8.4),
            _f("m1", "medium", "Verbose error messages", "CWE-209", 4.0),
        ],
        technologies=[],
    )


def _html() -> str:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    return render_document_html(
        projected, tier="valhalla", document="full_report", context={"domain": "svalbard.ca"}
    )


def _fix_html() -> str:
    """The Fix Actions document, which renders the compact finding card (F4.10)."""
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    return render_document_html(
        projected, tier="valhalla", document="fix_actions", context={"domain": "svalbard.ca"}
    )


def test_crit_high_have_remediation_share_callout() -> None:
    html = _html()
    # 2 crit/high findings -> each addresses round(100/2)=50%.
    assert (
        "Remediating this weakness would address 50% of critical and high severity findings."
        in html
    )
    assert "fcallout" in html


def test_medium_card_has_chip_row_not_callout() -> None:
    html = _html()
    assert "Risk Score" in html
    assert "Confidence" in html
    assert "Affected Assets" in html


def test_pill_score_is_whole_number_when_integral() -> None:
    html = _html()
    # CVSS 9.0 -> the pill renders the score as "9", never "9.0".
    assert ">CRITICAL 9<" in html
    assert ">CRITICAL 9.0<" not in html


def test_references_are_bulleted_links_with_glyph() -> None:
    html = _html()
    assert 'class="reflist"' in html
    assert "↗" in html  # external-link glyph (in Inter — no serif fallback)


def test_full_cards_are_borderless_variant() -> None:
    html = _html()
    assert 'class="finding full' in html
    assert 'class="finding compact' not in html  # full report never uses the compact variant


# --- F4.10 — Fix Actions (compact) finding card ---------------------------- #


def test_fix_actions_uses_compact_variant() -> None:
    html = _fix_html()
    assert 'class="finding compact' in html
    assert 'class="finding full' not in html  # Fix Actions never uses the full variant


def test_compact_card_affected_asset_is_a_bullet_not_a_table() -> None:
    html = _fix_html()
    # The compact card renders Affected Asset as a single bullet, not the 5-col table.
    assert 'class="assetlist"' in html
    assert 'class="assets"' not in html  # no Asset/IP/Service/Location/Severity table
    assert ">Affected Asset</div>" in html


def test_compact_card_drops_details_proof_and_compliance() -> None:
    html = _fix_html()
    # The compact card is "what to fix": no Details, no Proof, no Compliance chips.
    assert ">Details</div>" not in html
    assert ">Proof</div>" not in html
    assert ">Compliance Relevance</div>" not in html


def test_compact_card_keeps_mitigation_owner_and_references() -> None:
    html = _fix_html()
    assert ">Mitigation</div>" in html  # the fix itself stays
    assert 'class="ownerbox"' in html  # suggested-owner box stays
    assert 'class="reflist"' in html  # references stay
