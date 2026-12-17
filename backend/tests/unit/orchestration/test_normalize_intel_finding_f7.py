"""F7.2 — `_normalize_intel_finding` writes a human description and clean title,
never the ``<TYPE>; PoC: …; Matched: …`` token composition, and routes the PoC /
matched locator / testssl line into ``proof_of_concept`` (REAL-MID-05, REAL-MID-17,
REAL-VAL-18, REAL-MID-09).
"""

from __future__ import annotations

import re

from src.orchestration.handlers import _normalize_intel_finding, _postprocess_findings_cvss

_TOKEN_DESC_RE = re.compile(r"^[A-Z][A-Z0-9_]{3,};")


def _tls_row(finding: str, testssl_id: str, severity: str) -> dict:
    """Shape produced by testssl_va_adapter.normalize_ssl_probe_findings."""
    return {
        "finding_type": "tls_info",
        "data": {
            "type": "TLS_PROBE",
            "url": "https://svalbard.ca/",
            "matched_at": "svalbard.ca:443",
            "severity": severity,
            "description": f"{testssl_id}: {finding}",
            "cwe_id": "CWE-326",
            "testssl_id": testssl_id,
        },
        "source_tool": "testssl",
    }


def test_tls_deprecated_protocol_keeps_real_text_and_clean_title() -> None:
    out = _normalize_intel_finding(_tls_row("offered (deprecated)", "TLS1", "low"))
    # Title derived from the check, no tool name, no URL suffix.
    assert out["title"] == "Deprecated TLS 1.0 protocol supported"
    assert "—" not in out["title"] and "https://" not in out["title"]
    # Description is the real testssl line, never a token composition.
    assert out["description"] == "TLS1: offered (deprecated)"
    assert not _TOKEN_DESC_RE.match(out["description"])
    assert "PoC:" not in out["description"] and "TLS_PROBE" not in out["description"]
    # The testssl line is mirrored into proof_of_concept['finding'] for the gate.
    assert "TLS1" in out["proof_of_concept"]["finding"]
    # Location fields populated (were '—').
    assert out["affected_asset"] == "svalbard.ca:443"
    assert out["affected_endpoint"] == "https://svalbard.ca/"
    assert out["vuln_type"] == "tls_probe"


def test_tls_11_title_not_confused_with_10() -> None:
    out = _normalize_intel_finding(_tls_row("offered (deprecated)", "TLS1_1", "low"))
    assert out["title"] == "Deprecated TLS 1.1 protocol supported"


def test_tls_3des_weak_cipher_title() -> None:
    out = _normalize_intel_finding(_tls_row("offered", "cipherlist_3DES_IDEA", "medium"))
    assert out["title"] == "Weak 3DES/DES cipher suites supported"


def test_weak_tls_survives_the_gate_via_real_text() -> None:
    """The whole point of REAL-MID-17: a real weak-TLS row keeps medium+ because the
    testssl line is no longer overwritten by the token, so the gate sees the signal."""
    norm = _normalize_intel_finding(_tls_row("offered (deprecated)", "TLS1", "low"))
    out = _postprocess_findings_cvss([norm])
    tls = next(f for f in out if "TLS 1.0" in f["title"])
    assert tls["severity"] != "info"  # gate did NOT downgrade a real weak signal


def test_healthy_tls_row_has_no_weak_title_and_is_capped() -> None:
    norm = _normalize_intel_finding(_tls_row("offered", "TLS1_2", "info"))
    # No weak signal -> keep the generic observation label, not a fake weakness.
    assert norm["title"] == "TLS/SSL configuration observation"
    out = _postprocess_findings_cvss([norm])
    assert out[0]["severity"] == "info"


def test_whatweb_fingerprint_title_has_no_tool_name_or_url() -> None:
    raw = {
        "source_tool": "whatweb",
        "data": {
            "type": "WHATWEB_PLUGIN",
            "name": None,
            "url": "https://svalbard.ca/",
            "severity": "info",
            "description": "Vercel, Next.js",
        },
    }
    out = _normalize_intel_finding(raw)
    assert out["title"] == "Technology fingerprint"
    assert "WhatWeb" not in out["title"] and "https://" not in out["title"]
    assert out["description"] == "Vercel, Next.js"
    assert out["affected_endpoint"] == "https://svalbard.ca/"


def test_named_finding_keeps_name_and_moves_poc_to_evidence() -> None:
    raw = {
        "source_tool": "nuclei",
        "data": {
            "type": "exposed_panel",
            "name": "Admin panel exposed",
            "url": "https://app.svalbard.ca/admin",
            "severity": "medium",
            "description": "An administrative interface is reachable without authentication.",
            "poc": "https://app.svalbard.ca/admin",
        },
    }
    out = _normalize_intel_finding(raw)
    assert out["title"] == "Admin panel exposed"
    assert out["description"].startswith("An administrative interface")
    assert "PoC:" not in out["description"]
    assert "curl" in out["proof_of_concept"]["curl_command"]
    assert out["affected_endpoint"] == "https://app.svalbard.ca/admin"


def test_token_style_upstream_description_is_rejected() -> None:
    """A defensively token-shaped upstream description falls back to the name."""
    raw = {
        "data": {
            "type": "LINE_FINDING",
            "name": "Interesting line",
            "severity": "info",
            "description": "LINE_FINDING; PoC: curl -v 'https://x/'",
        },
    }
    out = _normalize_intel_finding(raw)
    assert out["description"] == "Interesting line"
    assert not _TOKEN_DESC_RE.match(out["description"])
