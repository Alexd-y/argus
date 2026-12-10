"""Block 4.2 — ISO 27001 / SOC 2 framework mapping tests."""

from __future__ import annotations

from src.reports.finding_metadata import apply_default_finding_metadata
from src.reports.framework_mapping import map_finding_frameworks


def _frameworks(mapped):
    return {m["framework"] for m in mapped}


def _control_ids(mapped, framework):
    return {m["control_id"] for m in mapped if m["framework"] == framework}


def test_cwe_mapping_xss():
    m = map_finding_frameworks({"cwe": "CWE-79"})
    assert _frameworks(m) == {"iso27001", "soc2"}
    assert "A.8.25" in _control_ids(m, "iso27001")
    assert "CC6.1" in _control_ids(m, "soc2")


def test_cwe_mapping_tls_crypto():
    m = map_finding_frameworks({"cwe": "326"})
    assert "A.8.24" in _control_ids(m, "iso27001")
    assert "CC6.7" in _control_ids(m, "soc2")


def test_control_names_resolved():
    m = map_finding_frameworks({"cwe": "CWE-350"})
    dnssec = next(x for x in m if x["control_id"] == "A.8.9")
    assert dnssec["control_name"] == "Configuration management"


def test_vuln_type_fallback_when_no_cwe():
    m = map_finding_frameworks({"vuln_type": "credential_exposure"})
    assert "A.5.34" in _control_ids(m, "iso27001")


def test_default_when_unknown():
    m = map_finding_frameworks({"title": "something", "cwe": "CWE-99999"})
    # Unknown CWE falls through to default mapping.
    assert "A.8.8" in _control_ids(m, "iso27001")
    assert "CC7.1" in _control_ids(m, "soc2")


def test_category_fallback_when_no_cwe_or_vuln_type():
    # MAP-FW-08 — ~90% of Ragnarøk findings carry no CWE; without the category
    # step they all collapse onto the generic default. Each slug must resolve to
    # a distinct, named control set.
    cases = {
        "network-exposure": ("A.8.20", "CC6.6"),
        "transport-security": ("A.8.24", "CC6.7"),
        "email-security": ("A.8.24", "CC6.6"),
        "web-security": ("A.8.9", "CC6.1"),
        "dns-domain-security": ("A.8.20", "CC6.6"),
        "cloud-security": ("A.8.3", "CC6.1"),
        "identity-exposure": ("A.8.5", "CC6.1"),
        "vulnerability-management": ("A.8.8", "CC7.1"),
    }
    for slug, (iso_id, soc_id) in cases.items():
        m = map_finding_frameworks({"category": slug})
        assert iso_id in _control_ids(m, "iso27001"), slug
        assert soc_id in _control_ids(m, "soc2"), slug
        assert all(c["control_name"] for c in m), f"{slug} has an unnamed control"


def test_cwe_wins_over_category():
    # A finding that carries both a CWE and a category resolves by CWE.
    m = map_finding_frameworks({"cwe": "CWE-89", "category": "web-security"})
    assert "A.8.25" in _control_ids(m, "iso27001")


def test_unknown_category_falls_to_default():
    m = map_finding_frameworks({"category": "no-such-slug"})
    assert "A.8.8" in _control_ids(m, "iso27001")
    assert "CC7.1" in _control_ids(m, "soc2")


def test_skip_default_suppresses_last_resort_mapping():
    # F2.7 — with skip_default, a finding that matches no CWE/vuln_type/category
    # contributes no mapping at all (used for info observations).
    assert map_finding_frameworks({"category": "no-such-slug"}, skip_default=True) == []
    # A specific match still resolves even with skip_default set.
    m = map_finding_frameworks({"cwe": "CWE-79"}, skip_default=True)
    assert "A.8.25" in _control_ids(m, "iso27001")


def test_metadata_annotates_compliance():
    f = {"title": "SQL injection", "cwe": "CWE-89", "severity": "high"}
    apply_default_finding_metadata(f)
    assert f.get("compliance")
    assert any(c["framework"] == "iso27001" for c in f["compliance"])


def test_metadata_does_not_overwrite_explicit_compliance():
    explicit = [{"framework": "iso27001", "control_id": "X", "control_name": "custom"}]
    f = {"title": "x", "cwe": "CWE-89", "compliance": explicit}
    apply_default_finding_metadata(f)
    assert f["compliance"] == explicit
