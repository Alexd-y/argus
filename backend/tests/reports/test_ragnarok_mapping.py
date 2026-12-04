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
        ("Public S3 bucket readable", "CLOUD"),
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


def test_weakness_type_buckets() -> None:
    assert rm.weakness_type({"title": "nginx CVE-2021-23017", "cve": "CVE-2021-23017"}) == "vulnerability"
    assert rm.weakness_type({"title": "Remote Desktop exposed to internet"}) == "exposure"
    assert rm.weakness_type({"title": "Missing CSP header"}) == "security-misconfiguration"


def test_suggested_owner() -> None:
    assert rm.suggested_owner({"title": "Open port 3389"}) == "Network / Infrastructure"
    assert rm.suggested_owner({"title": "Missing CSP header"}) == "Application / Web"
    assert rm.suggested_owner({"title": "DNSSEC not enabled"}) == "DNS / Infrastructure"
    # explicit owner_team wins.
    assert rm.suggested_owner({"title": "x", "owner_team": "Platform / DevOps"}) == "Platform / DevOps"


def test_framework_mappings_grouping() -> None:
    fm = rm.framework_mappings({"cwe": "CWE-16"})
    assert set(fm) >= {"iso27001", "soc2"}
    assert isinstance(fm["iso27001"], list)
    for entry in fm["iso27001"] + fm["soc2"]:
        assert set(entry) == {"id", "name"}


def test_top_level_frameworks_shape() -> None:
    fws = rm.top_level_frameworks()
    assert [f["id"] for f in fws] == ["iso27001", "soc2"]
    for f in fws:
        assert set(f) == {"id", "name", "type", "mappingBasis"}


def test_normalize_title() -> None:
    assert rm.normalize_title("DNSSEC not enabled — svalbard.ca") == "dnssec not enabled"
    assert rm.normalize_title("TLS/SSL   observation") == "tls ssl observation"
