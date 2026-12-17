"""F7-E2 / REAL-VAL-07 — discovered subdomains are shown with an honest tested
status.

A subdomain that recon enumerated but the web layer never tested must read as
"discovered only", never implied-tested; a subdomain that WAS web-tested (a
bounded per-host probe ran) reads as tested. The flag is threaded from the
report context through the Attack Surface host grid into the Assets & Subdomains
appendix (HTML + MD).
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.ragnarok_context import _subdomains_block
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
        technologies=[],
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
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
        ],
    )


def _ctx(*, tested: bool) -> dict:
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
                    "tested": tested,
                }
            ],
        },
    }


# --------------------------------------------------------------------------- #
# _attack_surface threads `tested` to the aggregated host
# --------------------------------------------------------------------------- #


def test_attack_surface_marks_subdomain_tested_true():
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx(tested=True)
    )
    hosts = {h["host"]: h for h in doc["attackSurface"]["hosts"]}
    assert hosts["dev.x.test"]["tested"] is True


def test_attack_surface_marks_discovered_only_subdomain_not_tested():
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx(tested=False)
    )
    hosts = {h["host"]: h for h in doc["attackSurface"]["hosts"]}
    assert hosts["dev.x.test"]["tested"] is False


def test_attack_surface_finding_host_is_tested():
    # A host that carries a finding was actively tested → tested True.
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx(tested=False)
    )
    hosts = {h["host"]: h for h in doc["attackSurface"]["hosts"]}
    assert hosts["api.x.test"]["tested"] is True


# --------------------------------------------------------------------------- #
# Appendix renders the tested status honestly
# --------------------------------------------------------------------------- #


def test_appendix_shows_discovered_only_for_untested_subdomain():
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html = render_document_html(
        projected, tier="valhalla", document="full_report", context=_ctx(tested=False)
    )
    md = render_markdown(projected, tier="valhalla", context=_ctx(tested=False))
    for blob in (html, md):
        assert "dev.x.test" in blob
        # The untested subdomain is labelled discovered-only, never implied tested.
        assert "Discovered only" in blob


def test_appendix_shows_tested_for_probed_subdomain():
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html = render_document_html(
        projected, tier="valhalla", document="full_report", context=_ctx(tested=True)
    )
    assert "dev.x.test" in html
    # A probed subdomain reads as tested.
    assert "Tested" in html


# --------------------------------------------------------------------------- #
# _subdomains_block enriches hosts from recon (tested set + ports)
# --------------------------------------------------------------------------- #


def test_subdomains_block_marks_web_tested_hosts():
    recon = {
        "pipeline_subdomains": [
            {"value": "dev.x.test", "ports": ["443/tcp"]},
            "mail.x.test",
        ],
        # A per-subdomain web probe ran against dev.x.test only.
        "security_headers_subdomains": {"dev.x.test": {"status_code": 200}},
    }
    block, count = _subdomains_block(recon, "x.test")
    assert count == 2
    hosts = {h["hostname"]: h for h in block["hosts"]}
    assert hosts["dev.x.test"]["tested"] is True
    assert hosts["dev.x.test"]["ports"] == ["443/tcp"]
    # Enumerated but not web-tested.
    assert hosts["mail.x.test"]["tested"] is False


def test_subdomains_block_no_probe_all_untested():
    recon = {"pipeline_subdomains": ["dev.x.test"]}
    block, _count = _subdomains_block(recon, "x.test")
    assert block["hosts"][0]["tested"] is False
