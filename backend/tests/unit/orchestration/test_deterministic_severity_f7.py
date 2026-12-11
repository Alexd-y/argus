"""F7.3 — deterministic severity: the same tool result gives the same
(title, severity, cvss) regardless of how many times the severity path runs, and a
later floor / LLM raise can never re-inflate a non-evidenced TLS observation
(REAL-MID-08, REAL-ASG-11).
"""

from __future__ import annotations

from src.orchestration.handlers import _normalize_intel_finding, _postprocess_findings_cvss
from src.reports.tls_severity_gate import gate_tls_finding


def _tls_row(finding: str, testssl_id: str, severity: str) -> dict:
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


def _triple(f: dict) -> tuple:
    return (f.get("title"), (f.get("severity") or "").lower(), f.get("cvss"))


def test_weak_tls_is_stable_across_repeated_normalisation() -> None:
    """Feeding the same tool result through the severity path repeatedly (as the
    quick/light/deep pipelines do) yields an identical (title, severity, cvss)."""
    results = []
    for _ in range(3):
        norm = _normalize_intel_finding(_tls_row("offered (deprecated)", "TLS1", "low"))
        out = _postprocess_findings_cvss([norm])
        tls = next(f for f in out if "TLS 1.0" in f["title"])
        # Idempotent re-run of the gate (handlers re-runs it after the severity floor).
        gate_tls_finding(tls)
        results.append(_triple(tls))
    assert len(set(results)) == 1, results
    title, sev, _cvss = results[0]
    assert sev != "info"  # a real weak-TLS signal keeps medium+ in every pass


def test_floor_cannot_reinflate_healthy_tls() -> None:
    """A healthy TLS observation that a later floor/LLM raised to medium is re-capped by
    the gate (the handlers.py re-run after apply_floor_to_findings)."""
    healthy = _normalize_intel_finding(_tls_row("offered", "TLS1_2", "info"))
    out = _postprocess_findings_cvss([healthy])
    tls = out[0]
    assert tls["severity"] == "info"
    # Simulate a later mutation inflating it.
    tls["severity"] = "medium"
    tls["cvss"] = 5.4
    # The re-run gate (what handlers now does after apply_floor_to_findings) re-caps it.
    gate_tls_finding(tls)
    assert tls["severity"] == "info"
    assert tls["cvss"] is None


def test_status_of_suspected_for_possible_or_weak() -> None:
    from src.api.schemas import Finding
    from src.reports.asgard_paid import _status_of

    possible = Finding(
        finding_id="h1",
        severity="low",
        title="Missing or insufficient rate limiting on login endpoint",
        description="Rapid requests did not trigger HTTP 429.",
        confidence="possible",
        evidence_classification="observed",  # a producer stamped this, but it is unverified
        validation_status="unverified",
        evidence_quality="weak",
    )
    assert _status_of(possible) == "suspected"

    confirmed = Finding(
        finding_id="c1",
        severity="high",
        title="SQL injection in id parameter",
        description="Error-based SQLi confirmed.",
        confidence="confirmed",
        evidence_classification="validated",
        validation_status="validated",
        evidence_quality="strong",
    )
    assert _status_of(confirmed) == "confirmed"
