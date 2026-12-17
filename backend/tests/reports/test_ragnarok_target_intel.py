"""F3-B — Target Intelligence section (§3 / F3.2).

The TI section is surfaced into the single tier-projected ``doc`` under the documented
``argus`` extension key and rendered by the shared section registry, so HTML and
Markdown agree. Rules exercised here:

* WHOIS / DNS / mail-auth / web-stack are granted to **every** tier.
* TLS and HTTP-header sub-blocks are granted only to Continuous (asgard) and Full
  Surface (valhalla) — never Overview (midgard) — matching §0.1 presence-matrix row 11.
* Uncollected values render their ``Not collected`` / ``Not assessed`` sentinel
  verbatim — never coerced to ``0`` (no invented data).
* No internal collector/tool name (``_provenance``) and no internal subdomain list ever
  reach customer bytes through the intel block (No-internals invariant).
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import build_ragnarok_json, render_ragnarok_json_str
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_LEAK_TOKENS = (
    "_provenance",
    "recon:ownership_evidence",
    "testssl",
    "whatweb",
    "httpx",
    "subdomain_enum",
    "dev.secret-internal.x.test",
)


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="Critical RDP exposed to the internet",
                description="Paid detail. " * 6,
                recommendation="Close the port.",
                cwe="CWE-16",
                cvss=9.1,
            )
        ],
        technologies=[],
    )


def _intel() -> dict:
    """Intel shaped exactly like ``midgard_free.build_midgard_intel`` output, carrying
    the two internal keys (``_provenance``, ``subdomains``) that must be stripped."""
    return {
        "whois": {
            "registrar": "Example Registrar LLC",
            "registrant_org": "Not collected",
            "created": "2019-04-02",
            "expires": "2027-04-02",
            "name_servers": ["ns1.x.test", "ns2.x.test"],
        },
        "dns": {
            "ns": ["ns1.x.test", "ns2.x.test"],
            "mx": ["mx.x.test"],
            "soa_primary_ns": "ns1.x.test",
        },
        "email_auth": {
            "dnssec": "Not assessed",
            "spf": "v=spf1 -all",
            "dmarc": "Not assessed",
            "dkim": "Not assessed",
        },
        "tls": {  # midgard cert shape — NOT the TI_TLS source; must be harmless
            "issuer": "Example CA",
            "subject": "x.test",
            "sans": ["x.test"],
            "not_before": "2026-01-01",
            "not_after": "2027-01-01",
            "protocols": ["TLSv1.2", "TLSv1.3"],
        },
        "ports": [],
        "technologies": ["nginx", "WordPress 6.4"],
        "subdomains": ["dev.secret-internal.x.test"],  # internal — must be stripped
        "asn": {"asn": "AS64500", "org": "Example Net"},
        "_provenance": {
            "whois": {"source": "recon:ownership_evidence(whois)", "collected_at": "t"},
            "technologies": {"source": "recon:tech_profile(whatweb/httpx)", "collected_at": "t"},
            "subdomains": {"source": "recon:subdomain_enum", "collected_at": "t"},
        },
    }


def _tls_analysis() -> dict:
    return {
        "summary": "TLS configuration reviewed.",
        "rows": [
            {"check": "TLS 1.0", "result": "not offered", "status": "ok", "detail": "disabled"},
            {"check": "TLS 1.2", "result": "offered", "status": "ok", "detail": "modern"},
        ],
        "remediation": ["Keep TLS 1.2+ only."],
    }


def _header_analysis() -> dict:
    return {
        "summary": "Security headers reviewed. 1 of 2 reviewed headers are present.",
        "rows": [
            {"header": "Content-Security-Policy", "present": False, "recommended": "Add a CSP."},
            {
                "header": "Strict-Transport-Security",
                "present": True,
                "recommended": "Present: keep max-age high.",
            },
        ],
    }


def _ctx() -> dict:
    return {
        "argus": {
            "intel": _intel(),
            "tls": _tls_analysis(),
            "headers": _header_analysis(),
        }
    }


_TIERS = (
    ("midgard", ReportTier.MIDGARD),
    ("asgard", ReportTier.ASGARD),
    ("valhalla", ReportTier.VALHALLA),
)


def test_json_argus_strips_provenance_and_internal_subdomains() -> None:
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx()
    )
    argus = doc["argus"]
    assert argus is not None
    intel = argus["intel"]
    assert "_provenance" not in intel
    assert "subdomains" not in intel  # internal key dropped from the surfaced intel
    # REAL-MID-15 — the cert-summary ``tls`` is stripped from the public intel: the TLS
    # section renders the richer ``argus.tls``, so the raw copy is a JSON-only duplicate.
    assert "tls" not in intel
    # The intel sub-blocks that ARE customer-safe survive.
    assert intel["whois"]["registrar"] == "Example Registrar LLC"
    assert intel["technologies"] == ["nginx", "WordPress 6.4"]
    # ASN and ports are kept and surfaced for their TI children (not stripped).
    assert intel["asn"] == {"asn": "AS64500", "org": "Example Net"}
    assert "ports" in intel


def test_asn_rendered_in_html_md_with_json_parity() -> None:
    # REAL-MID-15 — ``intel.asn`` is in the JSON, so it must also be rendered in HTML and
    # Markdown (the "Network (ASN)" child) to keep JSON <-> HTML/MD parity.
    for tier_str, rt in _TIERS:
        projected = classify_for_tier(_data(), rt)
        json_doc = build_ragnarok_json(projected, tier=tier_str, context=_ctx())
        assert json_doc["argus"]["intel"]["asn"]["asn"] == "AS64500"
        html_doc = render_document_html(
            projected, tier=tier_str, document="full_report", context=_ctx()
        )
        md_doc = render_markdown(projected, tier=tier_str, context=_ctx())
        for blob in (html_doc, md_doc):
            assert "Network (ASN)" in blob, tier_str
            assert "AS64500" in blob, tier_str
            assert "Example Net" in blob, tier_str


def test_ports_rendered_in_html_md_with_json_parity() -> None:
    # REAL-MID-15 — ``intel.ports`` stays in the JSON (it also feeds the hardening
    # service-exposure derivation), so it is rendered as the "Open ports / services"
    # child in HTML and Markdown to keep parity.
    ctx = _ctx()
    ctx["argus"]["intel"]["ports"] = [
        {"port": "22", "proto": "tcp", "service": "ssh"},
        {"port": "443", "proto": "tcp", "service": "https"},
    ]
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    json_doc = build_ragnarok_json(projected, tier="valhalla", context=ctx)
    assert json_doc["argus"]["intel"]["ports"][0]["port"] == "22"
    html_doc = render_document_html(projected, tier="valhalla", document="full_report", context=ctx)
    md_doc = render_markdown(projected, tier="valhalla", context=ctx)
    for blob in (html_doc, md_doc):
        assert "Open ports / services" in blob
        assert "22" in blob
        assert "ssh" in blob


def test_json_tls_headers_gated_below_continuous() -> None:
    mid = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.MIDGARD), tier="midgard", context=_ctx()
    )
    assert mid["argus"] is not None
    assert "tls" not in mid["argus"]  # Overview is not granted TLS/header analysis
    assert "headers" not in mid["argus"]
    for tier_str, rt in (("asgard", ReportTier.ASGARD), ("valhalla", ReportTier.VALHALLA)):
        doc = build_ragnarok_json(classify_for_tier(_data(), rt), tier=tier_str, context=_ctx())
        assert "tls" in doc["argus"], tier_str
        assert "headers" in doc["argus"], tier_str


def test_target_intelligence_rendered_at_every_tier() -> None:
    for tier_str, rt in _TIERS:
        projected = classify_for_tier(_data(), rt)
        html_doc = render_document_html(
            projected, tier=tier_str, document="full_report", context=_ctx()
        )
        md_doc = render_markdown(projected, tier=tier_str, context=_ctx())
        for blob in (html_doc, md_doc):
            assert "Target Intelligence" in blob, tier_str
            assert "Domain registration" in blob, tier_str
            assert "Email authentication" in blob, tier_str
            assert "Web stack" in blob, tier_str


def test_tls_and_headers_children_only_continuous_and_above() -> None:
    for tier_str, rt in _TIERS:
        projected = classify_for_tier(_data(), rt)
        html_doc = render_document_html(
            projected, tier=tier_str, document="full_report", context=_ctx()
        )
        md_doc = render_markdown(projected, tier=tier_str, context=_ctx())
        granted = tier_str in ("asgard", "valhalla")
        for blob in (html_doc, md_doc):
            assert ("HTTP security headers" in blob) is granted, (tier_str, "headers")
            # "TLS configuration reviewed." is the analysis summary (asgard/valhalla only).
            assert ("TLS configuration reviewed." in blob) is granted, (tier_str, "tls")


def test_header_tri_state_present_and_missing_render() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    for render in (
        render_document_html(projected, tier="valhalla", document="full_report", context=_ctx()),
        render_markdown(projected, tier="valhalla", context=_ctx()),
    ):
        assert "Present" in render
        assert "Missing" in render


def test_uncollected_values_render_sentinel_verbatim() -> None:
    projected = classify_for_tier(_data(), ReportTier.MIDGARD)
    md_doc = render_markdown(projected, tier="midgard", context=_ctx())
    html_doc = render_document_html(
        projected, tier="midgard", document="full_report", context=_ctx()
    )
    for blob in (md_doc, html_doc):
        assert "Not assessed" in blob  # email_auth.dnssec/dmarc/dkim
        assert "Not collected" in blob  # whois.registrant_org


def test_no_internal_collector_or_subdomain_names_leak() -> None:
    for tier_str, rt in _TIERS:
        projected = classify_for_tier(_data(), rt)
        html_doc = render_document_html(
            projected, tier=tier_str, document="full_report", context=_ctx()
        )
        md_doc = render_markdown(projected, tier=tier_str, context=_ctx())
        json_doc = render_ragnarok_json_str(projected, tier=tier_str, context=_ctx())
        for blob in (html_doc, md_doc, json_doc):
            for token in _LEAK_TOKENS:
                assert token not in blob, (tier_str, token)


def test_target_derived_values_cannot_inject_markdown_or_html() -> None:
    # TI values come from recon of an attacker-influenceable target (crafted WHOIS
    # registrant, SPF TXT record, tech banner). They must not inject a clickable link
    # (Markdown) or markup (HTML) into the customer report.
    payload_md = "[pwn](http://evil.example) | *x*"
    payload_html = "<img src=x onerror=alert(1)>"
    ctx = _ctx()
    ctx["argus"]["intel"]["whois"]["registrar"] = payload_md
    ctx["argus"]["intel"]["technologies"] = [payload_html]
    ctx["argus"]["intel"]["email_auth"]["spf"] = payload_md
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)

    md_doc = render_markdown(projected, tier="valhalla", context=ctx)
    # The injected link syntax is neutralised (control chars backslash-escaped): the
    # raw link never appears, and the escaped form of the payload is present instead.
    # (The document legitimately contains other reference links, so scope the check to
    # the injected payload itself, not to any ``](http`` anywhere.)
    assert "[pwn](http://evil.example)" not in md_doc
    assert "\\[pwn\\]\\(http://evil.example\\)" in md_doc

    html_doc = render_document_html(projected, tier="valhalla", document="full_report", context=ctx)
    # The raw tag never survives HTML-escaping.
    assert "<img src=x" not in html_doc
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_doc
