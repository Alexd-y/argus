"""F3-C — Attack Surface (§3.3): the per-host severity roll-up is section 2.1 (all
tiers), aggregated from the tier-projected finding targets so a LOCKED Overview finding
leaks no host; Full Surface folds in discovered subdomains and the Assets & Subdomains
appendix lists them.
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.ragnarok_sections import build_sections
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_TIERS = (
    ("midgard", ReportTier.MIDGARD),
    ("asgard", ReportTier.ASGARD),
    ("valhalla", ReportTier.VALHALLA),
)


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
                title="SQL injection on the login endpoint",
                description="Paid detail. " * 6,
                recommendation="Parameterise the query.",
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
            Finding(
                finding_id="idm",
                severity="medium",
                title="Missing security headers",
                description="Paid detail. " * 6,
                recommendation="Add headers.",
                cwe="CWE-693",
                cvss=5.1,
                affected_endpoint="https://www.x.test/",
            ),
        ],
        technologies=[],
    )


def _subdomain_ctx() -> dict:
    return {
        "domain": "x.test",
        "subdomains": {
            "target": "x.test",
            "discovered": 1,
            "method": ["passive"],
            "hosts": [
                {
                    "hostname": "dev.x.test",
                    "ipAddress": "203.0.113.9",
                    "ports": ["443/tcp"],
                    "source": "subdomain_enum",
                    "tested": False,
                }
            ],
        },
    }


def test_attack_surface_is_child_2_1_with_apex_all_tiers() -> None:
    for tier_str, rt in _TIERS:
        doc = build_ragnarok_json(
            classify_for_tier(_data(), rt), tier=tier_str, context={"domain": "x.test"}
        )
        asf = doc["attackSurface"]
        assert asf["apex"] == "x.test", tier_str
        sections = build_sections(doc, tier_str, "full_report")
        findings = next(s for s in sections if s.title == "Findings")
        assert findings.children[0].title == "Attack Surface", tier_str
        assert findings.children[0].number == f"{findings.number}.1", tier_str


def test_host_aggregation_counts_and_max_severity() -> None:
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.VALHALLA),
        tier="valhalla",
        context={"domain": "x.test"},
    )
    hosts = {h["host"]: h for h in doc["attackSurface"]["hosts"]}
    assert "api.x.test" in hosts
    api = hosts["api.x.test"]
    # Two findings on the same host aggregate; max severity is the highest present.
    assert api["findings"] == 2
    assert api["bySeverity"]["critical"] == 1
    assert api["bySeverity"]["high"] == 1
    assert api["bySeverity"]["medium"] == 0  # a real tally, not invented
    assert api["maxSeverity"] == "critical"
    assert api["source"] == "finding"
    # Highest-severity host sorts first.
    assert doc["attackSurface"]["hosts"][0]["host"] == "api.x.test"


def test_overview_locked_findings_do_not_leak_host() -> None:
    # Overview locks every non-teaser finding → null target → no host contributed.
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.MIDGARD), tier="midgard", context={"domain": "x.test"}
    )
    hosts = {h["host"] for h in doc["attackSurface"]["hosts"]}
    # Three distinct finding endpoints, but at most the single teaser host may surface.
    assert len(hosts) <= 1, hosts


def test_full_surface_folds_in_subdomains() -> None:
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_subdomain_ctx()
    )
    hosts = {h["host"]: h for h in doc["attackSurface"]["hosts"]}
    assert "dev.x.test" in hosts
    dev = hosts["dev.x.test"]
    assert dev["source"] == "subdomain"  # no finding of its own
    assert dev["findings"] == 0
    assert dev["maxSeverity"] is None
    assert dev["ports"] == ["443/tcp"]
    # A tier below Full Surface never folds in subdomains.
    asg = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.ASGARD), tier="asgard", context=_subdomain_ctx()
    )
    assert "dev.x.test" not in {h["host"] for h in asg["attackSurface"]["hosts"]}


def test_attack_surface_and_appendix_render_in_html_and_md() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html_doc = render_document_html(
        projected, tier="valhalla", document="full_report", context=_subdomain_ctx()
    )
    md_doc = render_markdown(projected, tier="valhalla", context=_subdomain_ctx())
    for blob in (html_doc, md_doc):
        assert "Attack Surface" in blob
        assert "api.x.test" in blob  # host from a finding
        assert "dev.x.test" in blob  # discovered subdomain (appendix)
        assert "Subdomains" in blob  # appendix heading (HTML escapes the "&")
