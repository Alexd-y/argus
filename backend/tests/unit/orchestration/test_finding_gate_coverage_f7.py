"""F7.1 — the evidence gate drops parser-artefact / coverage rows by vuln_type, so the
cleaned F7.2 titles still classify (REAL-ASG-08, REAL-VAL-18, REAL-MID-09, REAL-RR-16).

A technology fingerprint, a healthy-TLS observation, and the LINE_FINDING /
KEY_VALUE_SCAN parser rows are coverage, not findings. A weak-TLS row and a real
finding are kept.
"""

from __future__ import annotations

from src.orchestration.finding_gate import (
    EvidenceQuality,
    evidence_quality_of,
    gate_and_dedupe_findings,
)


def _q(f: dict) -> EvidenceQuality:
    return evidence_quality_of(f)


def test_whatweb_fingerprint_is_coverage_even_with_clean_title() -> None:
    f = {
        "title": "Technology fingerprint",  # F7.2 cleaned title (no token, no tool name)
        "vuln_type": "whatweb_plugin",
        "severity": "info",
        "description": "Vercel, Next.js",
        "proof_of_concept": {
            "url": "https://svalbard.ca/",
            "curl_command": "curl -v 'https://svalbard.ca/'",
        },
    }
    assert _q(f) == EvidenceQuality.NONE


def test_healthy_tls_observation_is_coverage() -> None:
    f = {
        "title": "TLS/SSL configuration observation",
        "vuln_type": "tls_probe",
        "severity": "info",
        "description": "TLS1_2: offered",
        "proof_of_concept": {"finding": "TLS1_2: offered", "matched_at": "svalbard.ca:443"},
    }
    assert _q(f) == EvidenceQuality.NONE


def test_weak_tls_row_is_kept() -> None:
    f = {
        "title": "Deprecated TLS 1.0 protocol supported",
        "vuln_type": "tls_probe",
        "severity": "low",
        "description": "TLS1: offered (deprecated)",
        "source_tool": "testssl",
        "proof_of_concept": {"finding": "TLS1: offered (deprecated)"},
    }
    assert _q(f) != EvidenceQuality.NONE


def test_parser_noise_rows_are_dropped() -> None:
    for vt in ("line_finding", "key_value_scan"):
        f = {
            "title": "Line Finding" if vt == "line_finding" else "Key Value Scan",
            "vuln_type": vt,
            "severity": "info",
            "description": "some long-enough description text here",
            "proof_of_concept": {"url": "https://svalbard.ca/"},
        }
        assert _q(f) == EvidenceQuality.NONE, vt


def test_gate_and_dedupe_drops_artefacts_keeps_real() -> None:
    findings = [
        {
            "title": "Technology fingerprint",
            "vuln_type": "whatweb_plugin",
            "severity": "info",
            "description": "Vercel, Next.js",
            "proof_of_concept": {"url": "https://svalbard.ca/"},
        },
        {
            "title": "TLS/SSL configuration observation",
            "vuln_type": "tls_probe",
            "severity": "info",
            "description": "TLS1_2: offered",
            "proof_of_concept": {"finding": "TLS1_2: offered"},
        },
        {
            "title": "Line Finding",
            "vuln_type": "line_finding",
            "severity": "info",
            "description": "ffuf line 200 https://svalbard.ca/",
            "proof_of_concept": {"url": "https://svalbard.ca/"},
        },
        {
            "title": "Deprecated TLS 1.0 protocol supported",
            "vuln_type": "tls_probe",
            "severity": "low",
            "description": "TLS1: offered (deprecated)",
            "source_tool": "testssl",
            "proof_of_concept": {"finding": "TLS1: offered (deprecated)"},
        },
        {
            "title": "SQL injection in id parameter",
            "vuln_type": "sqli",
            "severity": "high",
            "description": "Error-based SQL injection confirmed on the id parameter.",
            "proof_of_concept": {"payload": "id=1' OR '1'='1", "raw_response": "SQL syntax error"},
        },
    ]
    kept = gate_and_dedupe_findings(findings, scan_id="t")
    titles = {f["title"] for f in kept}
    assert "Technology fingerprint" not in titles
    assert "TLS/SSL configuration observation" not in titles
    assert "Line Finding" not in titles
    assert "Deprecated TLS 1.0 protocol supported" in titles
    assert "SQL injection in id parameter" in titles
    assert len(kept) == 2
