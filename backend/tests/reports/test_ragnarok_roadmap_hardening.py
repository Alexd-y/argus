"""F3.6 — Full-Surface-only deliverables: the deterministic remediation Roadmap
(Now / 30d / 90d) in the Executive Summary + Fix Actions, and the Server
Configuration Review table (between Target Intelligence and Compliance in the Full
Report). Both are absent below Full Surface and never invent data (Not assessed).
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.ragnarok_sections import (
    KIND_COMPLIANCE,
    KIND_HARDENING,
    KIND_ROADMAP,
    KIND_TARGET_INTELLIGENCE,
    build_sections,
)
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
        target="svalbard.ca",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=1, medium=2, low=0, info=1),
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
                title="SQL injection on login",
                description="Paid detail. " * 6,
                recommendation="Parameterise.",
                cwe="CWE-89",
                cvss=7.2,
                affected_endpoint="https://api.svalbard.ca/login",
            ),
            Finding(
                finding_id="idm1",
                severity="medium",
                title="Open redirect",
                description="Paid detail. " * 6,
                recommendation="Allowlist.",
                cwe="CWE-601",
                cvss=5.4,
                affected_endpoint="https://www.svalbard.ca/go",
            ),
            Finding(
                finding_id="idm2",
                severity="medium",
                title="Server banner version disclosure",
                description="Paid detail. " * 6,
                recommendation="Suppress banner.",
                cwe="CWE-200",
                cvss=3.1,
                affected_endpoint="https://www.svalbard.ca/",
            ),
            Finding(
                finding_id="idi",
                severity="info",
                title="Outdated jQuery component with known vulnerabilities",
                description="Paid detail. " * 6,
                recommendation="Upgrade.",
                cwe="CWE-1104",
                cvss=0.0,
                affected_endpoint="https://www.svalbard.ca/",
            ),
        ],
        technologies=["Vercel", "Next.js"],
    )


def _ctx(with_argus: bool = True) -> dict:
    ctx: dict = {"domain": "svalbard.ca"}
    if with_argus:
        ctx["argus"] = {
            "intel": {
                "ports": [{"port": "443"}, {"port": "22/tcp"}],
                "technologies": ["Vercel", "Next.js"],
            },
            "tls": {
                "rows": [
                    {
                        "check": "Negotiated protocols",
                        "result": "TLS 1.2, TLS 1.3",
                        "status": "pass",
                    },
                    {"check": "HSTS", "result": "present", "status": "pass"},
                ]
            },
            "headers": {
                "rows": [
                    {"header": "Content-Security-Policy", "present": False, "recommended": "set"},
                    {"header": "X-Content-Type-Options", "present": True, "recommended": "ok"},
                ]
            },
        }
    return ctx


# -- Roadmap ------------------------------------------------------------------


def test_roadmap_only_full_surface() -> None:
    for tier_str, rt in _TIERS:
        doc = build_ragnarok_json(classify_for_tier(_data(), rt), tier=tier_str, context=_ctx())
        if tier_str == "valhalla":
            assert doc["roadmap"] is not None, tier_str
        else:
            assert doc["roadmap"] is None, tier_str


def test_roadmap_buckets_are_deterministic() -> None:
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx()
    )
    buckets = {b["key"]: b for b in doc["roadmap"]["buckets"]}
    # Now = critical OR riskScore >= 9.0 (the RCE).
    assert buckets["now"]["count"] == 1
    # 30d = remaining high + medium with riskScore >= 5.0 (SQLi high + open redirect 5.4).
    assert buckets["30d"]["count"] == 2
    # 90d = the rest (medium < 5.0 banner + info outdated).
    assert buckets["90d"]["count"] == 2
    assert buckets["now"]["owners"]  # owners aggregated, non-empty


def test_roadmap_rendered_in_exec_summary_and_fix_actions() -> None:
    sections_es = build_sections(
        build_ragnarok_json(
            classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx()
        ),
        "valhalla",
        "executive_summary",
    )
    sections_fa = build_sections(
        build_ragnarok_json(
            classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx()
        ),
        "valhalla",
        "fix_actions",
    )
    assert any(s.kind == KIND_ROADMAP for s in sections_es)
    assert any(s.kind == KIND_ROADMAP for s in sections_fa)
    # Fix Actions: roadmap sits between the owner plan and the cards.
    kinds_fa = [s.kind for s in sections_fa]
    assert kinds_fa.index(KIND_ROADMAP) < kinds_fa.index("fix_actions")


# -- Hardening review ---------------------------------------------------------


def test_hardening_only_full_surface() -> None:
    for tier_str, rt in _TIERS:
        doc = build_ragnarok_json(classify_for_tier(_data(), rt), tier=tier_str, context=_ctx())
        if tier_str == "valhalla":
            assert doc["hardening"] is not None, tier_str
        else:
            assert doc["hardening"] is None, tier_str


def test_hardening_rows_and_platform() -> None:
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx()
    )
    hd = doc["hardening"]
    assert hd["platform"] == "vercel"
    by_area = {r["area"]: r for r in hd["rows"]}
    assert by_area["Transport security (TLS)"]["status"] == "pass"
    assert by_area["HTTP security headers"]["status"] == "weak"
    # Port 22 is a non-web service → weak, and it is named in the observation.
    assert by_area["Service exposure"]["status"] == "weak"
    assert "22" in by_area["Service exposure"]["observation"]
    # A version-disclosure finding exists → weak.
    assert by_area["Version disclosure"]["status"] == "weak"
    # An outdated-component finding exists → fail.
    assert by_area["Outdated components"]["status"] == "fail"
    # Vercel-specific header advice.
    assert "vercel.json" in by_area["HTTP security headers"]["recommended"]


def test_hardening_not_assessed_without_argus() -> None:
    # No argus payload AND no version/outdated finding → every source Not assessed →
    # section omitted (None), never a fabricated pass.
    benign = ReportData(
        report_id="r2",
        target="svalbard.ca",
        tenant_id="t1",
        summary=ReportSummary(critical=0, high=1, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="idh",
                severity="high",
                title="Reflected XSS on search",
                description="Paid detail. " * 6,
                recommendation="Encode output.",
                cwe="CWE-79",
                cvss=7.4,
                affected_endpoint="https://api.svalbard.ca/search",
            ),
        ],
        technologies=[],
    )
    doc = build_ragnarok_json(
        classify_for_tier(benign, ReportTier.VALHALLA),
        tier="valhalla",
        context=_ctx(with_argus=False),
    )
    assert doc["hardening"] is None


def test_hardening_sits_between_target_intel_and_compliance() -> None:
    doc = build_ragnarok_json(
        classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla", context=_ctx()
    )
    sections = build_sections(doc, "valhalla", "full_report")
    kinds = [s.kind for s in sections]
    assert KIND_HARDENING in kinds
    assert kinds.index(KIND_TARGET_INTELLIGENCE) < kinds.index(KIND_HARDENING)
    if KIND_COMPLIANCE in kinds:
        assert kinds.index(KIND_HARDENING) < kinds.index(KIND_COMPLIANCE)


def test_roadmap_and_hardening_render_html_and_md() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html_fa = render_document_html(
        projected, tier="valhalla", document="fix_actions", context=_ctx()
    )
    html_es = render_document_html(
        projected, tier="valhalla", document="executive_summary", context=_ctx()
    )
    html_fr = render_document_html(
        projected, tier="valhalla", document="full_report", context=_ctx()
    )
    md_doc = render_markdown(projected, tier="valhalla", context=_ctx())
    # Roadmap lives in the Executive Summary + Fix Actions documents (HTML/PDF).
    assert "Remediation Roadmap" in html_fa
    assert "Remediation Roadmap" in html_es
    # Hardening review lives in the Full Report (so it also appears in the MD mirror).
    assert "Server Configuration Review" in html_fr
    assert "Server Configuration Review" in md_doc
    # The Full Report / MD mirror does NOT carry the roadmap (spec section order).
    assert "Remediation Roadmap" not in md_doc
    # Tool-neutral "How to verify" guidance appears, host-substituted (no internal
    # tool/collector names, per the no-internals-in-customer-bytes invariant).
    assert "full TCP port range of svalbard.ca" in html_fr
    assert "Re-test the TLS endpoint" in md_doc
    # The hardening review must not name ARGUS's internal scanning stack.
    for leak in ("testssl", "whatweb", "httpx"):
        assert leak not in html_fr, leak
        assert leak not in md_doc, leak


def test_no_roadmap_hardening_below_full_surface_in_html() -> None:
    projected = classify_for_tier(_data(), ReportTier.ASGARD)
    html_fr = render_document_html(projected, tier="asgard", document="full_report", context=_ctx())
    html_fa = render_document_html(projected, tier="asgard", document="fix_actions", context=_ctx())
    assert "Server Configuration Review" not in html_fr
    assert "Remediation Roadmap" not in html_fa
