"""F3.8 — Overview (Midgard) teaser & projection contract.

Spec (PROMPT-ragnarok-report-suite-FIX.md §F3.8): the teaser is built with
``build_teaser_writeup``; ``select_teaser_finding`` never returns an
``exploit_demonstrated`` finding, **rejects token-style evidence**, and prefers a
configuration finding that has a KB recipe. The §A4 **source exclusion** must work on
production data — the producing tool is resolved from ``tool_name`` →
``provenance.source_tool`` → ``proof_of_concept.tool``. Overview **severity counts are
recomputed from the projected list**, and there is **no subdomain block at all** in the
Overview report.

Offline / pure (lives under tests/reports so it runs in default ``pytest -q``).
"""

from __future__ import annotations

import pytest
from src.api.schemas import Finding
from src.reports import midgard_free as mf
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import (
    _is_midgard_excluded_source,
    _resolve_source_tool,
    classify_for_tier,
)


def _summary(**kw: int) -> ReportSummary:
    base = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    base.update(kw)
    return ReportSummary(technologies=[], sslIssues=0, headerIssues=0, leaksFound=False, **base)


# ---------------------------------------------------------------------------
# Token-style evidence rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "[dns-saas-service-detection]",  # bracketed nuclei template id
        "[info] [dns] example.com",  # bracketed tags anywhere
        "nuclei: dns-saas-service-detection",  # line opens with a scanner name
        "httpx 200 OK",  # ditto
        "dns-saas-service-detection",  # multi-segment slug
        "a/b/c/d",  # slug with >=2 separators
        "nuclei",  # a bare tool name
        "AbCd1234EfGh5678IjKl9012MnOp",  # 28-char opaque token / hash
        "",  # empty
        "   ",  # whitespace only
    ],
)
def test_token_style_evidence_rejected(text: str) -> None:
    assert mf._is_token_style_evidence(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "DMARC record not published for example.com.",
        "Server header reveals nginx/1.18.0 in responses.",
        "The Strict-Transport-Security header is missing.",
        "TLS 1.0 and TLS 1.1 are still enabled.",
        "nginx",  # a short bare word is a legitimate observation fragment
        "No RRSIG/DS records present for svalbard.ca.",
    ],
)
def test_human_observation_accepted(text: str) -> None:
    assert mf._is_token_style_evidence(text) is False


def test_safe_evidence_falls_through_token_style_to_description() -> None:
    f = Finding(
        finding_id="f1",
        severity="low",
        title="DMARC has no aggregate reporting (rua)",
        description="DMARC policy is p=none, offering no protection.",
        cwe="CWE-16",
        observed_impact="[dns-saas-service-detection]",  # token-style → skipped
        tool_output_excerpt="nuclei",  # token-style → skipped
    )
    # Falls through the two token-style fields to the prose description.
    assert mf._safe_evidence_for(f) == "DMARC policy is p=none, offering no protection."


def test_candidate_rejected_when_only_evidence_is_token_style() -> None:
    # A safe-config DMARC finding whose every descriptive field is token-style has no
    # safe observation → it is NOT a teaser candidate and never becomes the free sample.
    token_only = Finding(
        finding_id="f-dmarc",
        severity="low",
        title="DMARC not enforced",
        description="[dmarc-detect]",
        cwe="CWE-16",
        observed_impact="nuclei",
        tool_output_excerpt="dmarc-policy-none-detection",
    )
    assert mf._is_safe_teaser_candidate(token_only) is False
    assert mf._safe_evidence_for(token_only) == ""


def test_teaser_prefers_clean_candidate_over_token_only() -> None:
    token_only = Finding(
        finding_id="f-dmarc",
        severity="low",
        title="DMARC not enforced",
        description="[dmarc-detect]",
        cwe="CWE-16",
        observed_impact="nuclei",
    )
    clean = Finding(
        finding_id="f-dnssec",
        severity="low",
        title="DNSSEC not enabled",
        description="The zone is unsigned; resolvers cannot validate records.",
        cwe="CWE-350",
        observed_impact="No RRSIG/DS records present for svalbard.ca.",
    )
    teaser = mf.select_teaser_finding([token_only, clean])
    assert teaser is not None
    assert teaser.title == "DNSSEC not enabled"
    writeup = mf.build_teaser_writeup(teaser)
    assert not mf._is_token_style_evidence(writeup["evidence"])


# ---------------------------------------------------------------------------
# Source exclusion on production data (tool_name → provenance → proof_of_concept)
# ---------------------------------------------------------------------------


def test_resolve_source_tool_priority_chain() -> None:
    # 1. tool_name wins when present.
    assert (
        _resolve_source_tool(
            Finding(
                severity="low",
                title="t",
                description="d",
                tool_name="Nuclei",
                provenance={"source_tool": "spiderfoot"},
            )
        )
        == "nuclei"
    )
    # 2. provenance.source_tool when tool_name is empty.
    assert (
        _resolve_source_tool(
            Finding(
                severity="low",
                title="t",
                description="d",
                provenance={"source_tool": "SpiderFoot"},
            )
        )
        == "spiderfoot"
    )
    # 3. proof_of_concept.tool when the first two are empty.
    assert (
        _resolve_source_tool(
            Finding(
                severity="low",
                title="t",
                description="d",
                proof_of_concept={"tool": "SpiderFoot"},
            )
        )
        == "spiderfoot"
    )
    # Nothing to resolve.
    assert _resolve_source_tool(Finding(severity="low", title="t", description="d")) == ""


def test_source_exclusion_matches_via_provenance_and_poc() -> None:
    via_prov = Finding(
        severity="low", title="t", description="d", provenance={"source_tool": "spiderfoot"}
    )
    via_poc = Finding(
        severity="low", title="t", description="d", proof_of_concept={"tool": "spiderfoot"}
    )
    not_excluded = Finding(severity="low", title="t", description="d", tool_name="nuclei")
    assert _is_midgard_excluded_source(via_prov) is True
    assert _is_midgard_excluded_source(via_poc) is True
    assert _is_midgard_excluded_source(not_excluded) is False


def test_midgard_drops_passive_source_resolved_from_provenance() -> None:
    data = ReportData(
        report_id="r1",
        target="https://acme.test",
        tenant_id="t1",
        summary=_summary(critical=1, low=1),
        findings=[
            Finding(
                finding_id="f-crit",
                severity="critical",
                title="Critical RDP exposed",
                description="Paid detail about the exposure. " * 4,
                tool_name="nuclei",
            ),
            # tool_name empty; the producing tool only lives on provenance (production
            # shape) — the §A4 exclusion must still catch it.
            Finding(
                finding_id="f-sf",
                severity="low",
                title="Passive OSINT mention",
                description="A passive OSINT observation. " * 4,
                provenance={"source_tool": "spiderfoot"},
            ),
        ],
        technologies=[],
    )
    projected = classify_for_tier(data, ReportTier.MIDGARD)
    titles = {f.title for f in projected.findings}
    assert "Passive OSINT mention" not in titles
    assert "Critical RDP exposed" in titles


# ---------------------------------------------------------------------------
# Severity counts recomputed from the projected list
# ---------------------------------------------------------------------------


def test_overview_severity_counts_recomputed_from_projected_list() -> None:
    data = ReportData(
        report_id="r1",
        target="acme.test",
        tenant_id="t1",
        summary=_summary(critical=1, low=1),
        findings=[
            Finding(
                finding_id="f-crit",
                severity="critical",
                title="Critical RDP exposed",
                description="Paid detail about the exposure. " * 4,
                tool_name="nuclei",
            ),
            Finding(
                finding_id="f-sf",
                severity="low",
                title="Passive OSINT mention",
                description="A passive OSINT observation. " * 4,
                provenance={"source_tool": "spiderfoot"},
            ),
        ],
        technologies=[],
    )
    projected = classify_for_tier(data, ReportTier.MIDGARD)
    doc = build_ragnarok_json(projected, tier="midgard", context={"domain": "acme.test"})
    summary = doc["summary"]
    by_sev = summary["bySeverity"]
    # The excluded SpiderFoot (low) finding must NOT inflate the counts: only the
    # projected nuclei critical survives.
    assert summary["total"] == 1
    assert by_sev["critical"] == 1
    assert by_sev["low"] == 0
    assert sum(by_sev.values()) == summary["total"]


# ---------------------------------------------------------------------------
# No subdomain block in the Overview report
# ---------------------------------------------------------------------------


def _overview_ctx_with_subdomains() -> dict:
    # Intel shaped like midgard_free.build_midgard_intel output — carrying the internal
    # keys (subdomains, _provenance) the Overview must strip — plus a top-level subdomain
    # payload that is Full-Surface-only.
    return {
        "domain": "acme.test",
        "argus": {
            "intel": {
                "whois": {"registrar": "Example Registrar LLC"},
                "dns": {"ns": ["ns1.acme.test"], "mx": []},
                "email_auth": {"dmarc": "Not assessed"},
                "technologies": ["nginx"],
                "subdomains": ["www.acme.test", "api.acme.test"],
                "_provenance": {"subdomains": {"source": "recon:subdomain_enum"}},
            },
        },
        "subdomains": {"target": "acme.test", "discovered": 2, "method": ["ct"], "hosts": []},
        "subdomainsDiscovered": 2,
    }


def _overview_data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="acme.test",
        tenant_id="t1",
        summary=_summary(medium=1),
        findings=[
            Finding(
                finding_id="f-med",
                severity="medium",
                title="DMARC has no aggregate reporting (rua)",
                description="DMARC published but defines no rua= address.",
                cwe="CWE-16",
                observed_impact="DMARC policy is p=none, offering no protection.",
                tool_name="nuclei",
            ),
        ],
        technologies=["nginx"],
    )


def test_overview_doc_has_no_subdomain_block() -> None:
    projected = classify_for_tier(_overview_data(), ReportTier.MIDGARD)
    doc = build_ragnarok_json(projected, tier="midgard", context=_overview_ctx_with_subdomains())
    # Top-level subdomain appendix is Full-Surface-only.
    assert doc["subdomains"] is None
    assert doc["summary"]["subdomainsDiscovered"] is None
    # The Target Intelligence intel block drops the internal subdomain list and the
    # collector-named provenance before it reaches customer bytes.
    intel = doc["argus"]["intel"]
    assert "subdomains" not in intel
    assert "_provenance" not in intel
    # The customer-safe sub-blocks survive.
    assert intel["whois"]["registrar"] == "Example Registrar LLC"


def test_overview_rendered_html_md_have_no_subdomain_heading() -> None:
    projected = classify_for_tier(_overview_data(), ReportTier.MIDGARD)
    ctx = _overview_ctx_with_subdomains()
    html_fr = render_document_html(projected, tier="midgard", document="full_report", context=ctx)
    md_doc = render_markdown(projected, tier="midgard", context=ctx)
    # No "Subdomains Discovered (0) — Not collected" (the defect) and no subdomain
    # heading anywhere in the Overview documents.
    for blob in (html_fr, md_doc):
        assert "Subdomains Discovered" not in blob
        assert "Subdomains" not in blob
        # Target Intelligence itself is still rendered (web stack survives).
        assert "nginx" in blob
