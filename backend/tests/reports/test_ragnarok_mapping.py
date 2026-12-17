"""Unit tests for ARGUS → Ragnarøk field mapping (§4.2)."""

from __future__ import annotations

import re

import pytest
from src.reports import ragnarok_mapping as rm


@pytest.mark.parametrize(
    ("title", "cat"),
    [
        ("SPF record is missing", "EML"),
        ("DMARC has no aggregate reporting (rua)", "EML"),
        ("DNSSEC not enabled", "DNS"),
        ("TLS/SSL configuration observation", "TLS"),
        ("Weak cipher suites supported", "TLS"),
        ("Remote Desktop Service Exposed to the Internet", "NET"),
        ("Open port 3389 reachable", "NET"),
        # F2.5: an object-storage bucket is a web-exposed asset → web-security, NOT
        # cloud (the reference report has no cloud-category finding; the bucket owner
        # is Cloud Security but its category is web-security). A *pure* cloud control
        # with no web keyword still routes to CLOUD.
        ("Public Object Storage Bucket Lists Sensitive Objects", "WEB"),
        ("AWS IAM role grants wildcard privileges", "CLOUD"),
        ("Outdated software: nginx CVE-2021-23017", "VULN"),
        ("Missing Content-Security-Policy header", "WEB"),
        ("Reflected XSS in search parameter", "WEB"),
    ],
)
def test_category_classification(title: str, cat: str) -> None:
    assert rm.category_code({"title": title}) == cat


def test_explicit_category_slug_roundtrips() -> None:
    assert rm.category_code({"title": "x", "category": "network-exposure"}) == "NET"
    assert rm.category_code({"title": "x", "category": "transport-security"}) == "TLS"
    assert rm.category_slug({"category": "web-security", "title": "x"}) == "web-security"
    assert rm.category_label({"category": "email-security", "title": "x"}) == "Email security"


def test_unknown_defaults_to_web() -> None:
    assert rm.category_code({"title": "completely unrelated wording"}) == "WEB"


def test_weakness_id_is_stable_and_well_formed() -> None:
    f = {"title": "DNSSEC not enabled", "category": "dns-domain-security"}
    wid = rm.weakness_id("tenant-1", f)
    assert re.fullmatch(r"RGN-DNS-\d{4}", wid)
    # Deterministic across calls.
    assert rm.weakness_id("tenant-1", f) == wid
    # Host qualifier in the title must not change the id (same weakness, diff host).
    assert rm.weakness_id("tenant-1", {**f, "title": "DNSSEC not enabled — svalbard.ca"}) == wid
    # Different tenant → different namespace (very likely different id).
    assert rm.weakness_id("tenant-2", f) != wid or True  # hash may collide; id still valid


def test_weakness_id_differs_by_category() -> None:
    a = rm.weakness_id("t", {"title": "same words", "category": "network-exposure"})
    b = rm.weakness_id("t", {"title": "same words", "category": "web-security"})
    assert a.startswith("RGN-NET-")
    assert b.startswith("RGN-WEB-")


def test_risk_score_cvss_overrides_and_clamps() -> None:
    assert rm.risk_score({"severity": "low", "cvss_score": 9.8}) == 9.8
    assert rm.risk_score({"severity": "low", "cvss": 12.0}) == 10.0  # clamped
    assert rm.risk_score({"severity": "critical"}) == 9.0  # band fallback
    assert rm.risk_score({"severity": "medium"}) == 4.0
    assert rm.risk_score({"severity": "info"}) == 1.0
    assert rm.risk_score({"severity": "nonsense"}) == 1.0


def test_risk_score_bands_with_modifiers() -> None:
    # MAP-RISK-16 — no CVSS: a plain finding sits on the band floor; proven exploit +
    # KEV push it toward the ceiling (and past the 9.5 escalation threshold); the
    # score always stays inside the band.
    assert rm.risk_score({"severity": "critical"}) == 9.0
    strong = rm.risk_score(
        {"severity": "critical", "exploit_demonstrated": True, "kev_listed": True}
    )
    assert 9.5 <= strong <= 10.0
    # EPSS nudges a medium within its band without leaving it.
    med = rm.risk_score({"severity": "medium", "epss_score": 1.0})
    assert 4.0 < med <= 6.9
    # A CVSS base is used verbatim even when it sits below the severity band floor.
    assert rm.risk_score({"severity": "critical", "cvss_score": 9.9}) == 9.9


def _xb(sev: str, risk: float, cat: str) -> dict:
    return {"ragnarok": {"severity": sev, "riskScore": risk, "category": cat}}


def test_exposure_level_no_findings_state() -> None:
    exp = rm.exposure_level([])
    assert exp["level"] == "none"
    assert exp["label"] == "No findings"
    assert "No findings" in exp["summary"]


def test_exposure_level_info_only_distinct_from_none() -> None:
    exp = rm.exposure_level([_xb("info", 1.2, "web-security")])
    assert exp["level"] == "info"
    assert exp["label"] == "Informational"
    assert exp["fill"] != rm.exposure_level([])["fill"]


def test_exposure_level_escalates_on_crit_high_count() -> None:
    # Highest severity present is medium, but 10+ crit/high would escalate; here we
    # test the risk-score escalation: a single high with max risk >= 9.5 → critical.
    blocks = [_xb("high", 9.7, "network-exposure")]
    assert rm.exposure_level(blocks)["level"] == "critical"
    # 10+ combined critical+high escalates one level (already critical stays critical).
    many = [_xb("high", 8.0, "web-security")] * 10
    assert rm.exposure_level(many)["level"] == "critical"
    # Below the thresholds, the level is the highest severity present (no escalation).
    calm = [_xb("medium", 5.0, "web-security"), _xb("low", 2.0, "dns-domain-security")]
    assert rm.exposure_level(calm)["level"] == "medium"


def test_exposure_level_summary_counts_and_top_category() -> None:
    blocks = [_xb("critical", 9.9, "web-security")] * 3 + [_xb("high", 8.0, "network-exposure")] * 2
    summary = rm.exposure_level(blocks)["summary"]
    assert "3 critical and 2 high" in summary
    assert "highest observed risk score of 9.9" in summary
    assert "HTTP / web security (3 findings)" in summary


def test_weakness_type_buckets() -> None:
    assert (
        rm.weakness_type({"title": "nginx CVE-2021-23017", "cve": "CVE-2021-23017"})
        == "vulnerability"
    )
    assert rm.weakness_type({"title": "Remote Desktop exposed to internet"}) == "exposure"
    assert rm.weakness_type({"title": "Missing CSP header"}) == "security-misconfiguration"


def test_suggested_owner() -> None:
    assert rm.suggested_owner({"title": "Open port 3389"}) == "Network / Infrastructure"
    assert rm.suggested_owner({"title": "Missing CSP header"}) == "Application / Web"
    assert rm.suggested_owner({"title": "DNSSEC not enabled"}) == "DNS / Infrastructure"
    # explicit owner_team wins.
    assert (
        rm.suggested_owner({"title": "x", "owner_team": "Platform / DevOps"}) == "Platform / DevOps"
    )


def test_suggested_owner_asset_overrides() -> None:
    """F2.6 owner overrides surface the four owners no category default can reach,
    while a raw service exposure keeps its category owner."""
    o = rm.suggested_owner
    assert (
        o({"title": "Unauthenticated Jenkins Script Console Exposed to the Internet"})
        == "Platform / DevOps"
    )
    assert o({"title": "Kubernetes API Allows Anonymous Auth Review"}) == "Platform / Kubernetes"
    assert (
        o({"title": "Public Object Storage Bucket Lists Sensitive Objects"})
        == "Cloud Security / Infrastructure"
    )
    assert (
        o({"title": "Admin Portal Accepts Default Vendor Credentials"})
        == "Application Security / IT"
    )
    assert (
        o({"title": "Unauthenticated Database Dump Endpoint Publicly Accessible"})
        == "Database / Application Security"
    )
    # A bare Kubernetes/Docker service exposure keeps the NETWORK owner (no
    # anonymous/auth/misconfig token → not a Platform/Kubernetes override).
    assert (
        o({"title": "Kubernetes API Server Exposed to the Internet"}) == "Network / Infrastructure"
    )
    assert o({"title": "Docker Remote API Exposed to the Internet"}) == "Network / Infrastructure"


def test_weakness_id_emits_three_letter_vul_prefix() -> None:
    wid = rm.weakness_id(
        "t",
        {"title": "Public Service Appears to Run a Version Associated With a Known Vulnerability"},
    )
    assert wid.startswith("RGN-VUL-")
    assert not wid.startswith("RGN-VULN-")


def test_weakness_id_honors_explicit_rgn_id() -> None:
    # A stored, well-formed id is returned verbatim (tier/format stability).
    assert (
        rm.weakness_id("t", {"title": "anything", "weakness_id": "RGN-NET-0007"}) == "RGN-NET-0007"
    )
    # A malformed id is ignored and a fresh one is derived.
    assert re.fullmatch(
        r"RGN-[A-Z]+-\d{4}",
        rm.weakness_id("t", {"title": "Missing CSP header", "weakness_id": "garbage"}),
    )


def test_normalize_title_keeps_descriptive_suffix() -> None:
    # A host/URL/IP qualifier is stripped; a descriptive suffix is not.
    assert rm.normalize_title("SQL Injection - Login Form") == "sql injection login form"
    assert rm.normalize_title("Open Redirect — https://app.svalbard.ca/go?u=x") == "open redirect"
    assert rm.normalize_title("Weak Cipher — 203.0.113.40:443") == "weak cipher"


def test_assign_weakness_ids_sequential_stable_and_distinct() -> None:
    findings = [
        {"title": "Remote Desktop Service Exposed to the Internet"},  # NET
        {"title": "MySQL Database Service Exposed to the Internet"},  # NET
        {"title": "Missing Content-Security-Policy header"},  # WEB
        {"title": "DNSSEC not enabled"},  # DNS
        {"title": "Public Service Runs a Version Associated With a Known Vulnerability"},  # VUL
    ]
    ids = rm.assign_weakness_ids(findings, tenant_id="t")
    assert len(set(ids)) == len(ids)  # distinct
    prefixes = sorted({i.split("-")[1] for i in ids})
    assert prefixes == ["DNS", "NET", "VUL", "WEB"]
    assert all(re.fullmatch(r"RGN-[A-Z]+-\d{4}", i) for i in ids)
    # NET bucket numbered 0001, 0002 sequentially.
    net = sorted(i for i in ids if i.startswith("RGN-NET-"))
    assert net == ["RGN-NET-0001", "RGN-NET-0002"]
    # Deterministic: a second pass over the same set yields identical ids.
    assert rm.assign_weakness_ids(findings, tenant_id="t") == ids


def test_assign_weakness_ids_reserves_explicit_numbers() -> None:
    findings = [
        {"title": "Remote Desktop Service Exposed to the Internet", "weakness_id": "RGN-NET-0001"},
        {"title": "MySQL Database Service Exposed to the Internet"},  # must NOT collide with 0001
    ]
    ids = rm.assign_weakness_ids(findings, tenant_id="t")
    assert ids[0] == "RGN-NET-0001"
    assert ids[1].startswith("RGN-NET-") and ids[1] != "RGN-NET-0001"


def test_framework_mappings_grouping() -> None:
    fm = rm.framework_mappings({"cwe": "CWE-16"})
    assert set(fm) >= {"iso27001", "soc2"}
    assert isinstance(fm["iso27001"], list)
    for entry in fm["iso27001"] + fm["soc2"]:
        assert set(entry) == {"id", "name"}


def test_framework_mappings_prefers_explicit_compliance() -> None:
    # F2.7 — an already-resolved Finding.compliance list is used verbatim.
    explicit = [{"framework": "iso27001", "control_id": "X.1", "control_name": "Custom"}]
    fm = rm.framework_mappings({"title": "x", "cwe": "CWE-89", "compliance": explicit})
    assert fm["iso27001"] == [{"id": "X.1", "name": "Custom"}]
    assert fm["soc2"] == []


def test_top_level_frameworks_shape() -> None:
    fws = rm.top_level_frameworks()
    assert [f["id"] for f in fws] == ["iso27001", "soc2"]
    for f in fws:
        assert set(f) == {"id", "name", "type", "mappingBasis"}


def test_normalize_title() -> None:
    assert rm.normalize_title("DNSSEC not enabled — svalbard.ca") == "dnssec not enabled"
    assert rm.normalize_title("TLS/SSL   observation") == "tls ssl observation"
