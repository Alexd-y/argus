"""F3-D — Compliance Relevance control tables (§3.4).

Continuous + Full Surface only. Per framework: an h3, ``{mappingBasis} · {n} mapped
findings``, and a Control · Name · Findings · Crit · High · Med table aggregated from the
per-finding control mappings. Per-finding cards carry ``{id} · {name}`` chips. Replaces
the OWASP roll-up.
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=1, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="SQL injection on login",
                description="Paid detail. " * 6,
                recommendation="Parameterise queries.",
                cwe="CWE-89",
                cvss=9.1,
                affected_endpoint="https://api.x.test/login",
            ),
            Finding(
                finding_id="idh",
                severity="high",
                title="Reflected XSS on search",
                description="Paid detail. " * 6,
                recommendation="Encode output.",
                cwe="CWE-79",
                cvss=7.4,
                affected_endpoint="https://api.x.test/search",
            ),
        ],
        technologies=[],
    )


def test_compliance_tier_gated() -> None:
    mid = build_ragnarok_json(classify_for_tier(_data(), ReportTier.MIDGARD), tier="midgard")
    assert mid["compliance"] == []  # Overview is not granted compliance
    for tier_str, rt in (("asgard", ReportTier.ASGARD), ("valhalla", ReportTier.VALHALLA)):
        doc = build_ragnarok_json(classify_for_tier(_data(), rt), tier=tier_str)
        ids = {fw["id"] for fw in doc["compliance"]}
        assert ids == {"iso27001", "soc2"}, tier_str


def test_compliance_control_aggregation() -> None:
    doc = build_ragnarok_json(classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla")
    iso = next(fw for fw in doc["compliance"] if fw["id"] == "iso27001")
    assert iso["name"] == "ISO/IEC 27001:2022"
    assert iso["mappingBasis"]
    # Both findings map to at least one ISO control.
    assert iso["mappedFindings"] >= 1
    assert iso["controls"], "expected at least one aggregated control row"
    for c in iso["controls"]:
        assert c["id"] and c["findings"] >= 1
        # Per-severity counts never exceed the control's finding count.
        assert c["critical"] + c["high"] + c["medium"] <= c["findings"]


def test_compliance_rendered_html_md() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html_doc = render_document_html(projected, tier="valhalla", document="full_report")
    md_doc = render_markdown(projected, tier="valhalla")
    for blob in (html_doc, md_doc):
        assert "Compliance Relevance" in blob
        assert "ISO/IEC 27001:2022" in blob
        assert "mapped finding" in blob
        # Control table column headers.
        assert "Findings" in blob and "Crit" in blob
        # Disclaimer callout text.
        assert "indicative" in blob


def test_per_finding_compliance_chips_show_id_and_name() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html_doc = render_document_html(projected, tier="valhalla", document="full_report")
    md_doc = render_markdown(projected, tier="valhalla")
    # A chip / line pairs the control id with its name via the " · " separator.
    assert " · " in html_doc
    doc = build_ragnarok_json(projected, tier="valhalla")
    sample = None
    for fb in doc["findings"]:
        fm = (fb.get("classification") or {}).get("frameworkMappings") or {}
        for controls in fm.values():
            if controls:
                sample = controls[0]
                break
        if sample:
            break
    assert sample is not None, "expected a finding with a framework mapping"
    assert sample["id"] in html_doc
    assert "**Compliance:**" in md_doc


def test_compliance_absent_from_midgard_render() -> None:
    projected = classify_for_tier(_data(), ReportTier.MIDGARD)
    html_doc = render_document_html(projected, tier="midgard", document="full_report")
    md_doc = render_markdown(projected, tier="midgard")
    assert "Compliance Relevance" not in html_doc
    assert "Compliance Relevance" not in md_doc
