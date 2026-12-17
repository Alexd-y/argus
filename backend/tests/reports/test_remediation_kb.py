"""F2.1–F2.4 — remediation KB + finding-view derivation.

Covers the production-shape blockers: every finding gets a real fix (never empty),
a DMARC finding never gets the security-header recipe (REAL-ASG-07), evidence is
built from the PoC and not the description/impact (REAL-RR-02), and the target
block never puts a resource label in the host column (VAL-TGT-25).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from src.reports import ragnarok_mapping as rm
from src.reports import remediation_kb as kb

_SAMPLE = (
    Path(__file__).resolve().parents[2].parent
    / "docs"
    / "develop"
    / "report-design-reference"
    / "sample_report.json"
)


@pytest.fixture(scope="module")
def sample() -> list[dict[str, Any]]:
    return json.loads(_SAMPLE.read_text(encoding="utf-8"))["findings"]


# --------------------------------------------------------------------------- #
# Knowledge base
# --------------------------------------------------------------------------- #
def test_kb_covers_every_sample_title_with_a_specific_entry(sample: list[dict[str, Any]]) -> None:
    misses = []
    for f in sample:
        r = f["ragnarok"]
        cwe = (f.get("classification", {}).get("cwe") or [None])[0]
        entry, matched = kb.lookup(r["title"], cwe=cwe, category=r["category"])
        if entry is None or not matched:
            misses.append(r["title"])
    assert not misses, "KB misses (should be 0 for the reference set):\n" + "\n".join(misses)


def test_kb_entry_category_matches_finding_category(sample: list[dict[str, Any]]) -> None:
    bad = []
    for f in sample:
        r = f["ragnarok"]
        cwe = (f.get("classification", {}).get("cwe") or [None])[0]
        entry, _ = kb.lookup(r["title"], cwe=cwe, category=r["category"])
        if entry and entry.category != r["category"]:
            bad.append((r["title"], r["category"], entry.category))
    assert not bad, f"KB category mismatches: {bad}"


@pytest.mark.parametrize(
    "title", ["DMARC Record Missing", "SPF Record Missing", "DKIM Signature Absent"]
)
def test_email_findings_never_get_security_header_recipe(title: str) -> None:
    # The DMARC-gets-CSP regression: a CWE-16 email finding must get the email recipe.
    entry, matched = kb.lookup(title, cwe="CWE-16", category="email-security")
    assert matched and entry is not None
    assert entry.category == "email-security"
    joined = " ".join(entry.steps).lower()
    assert "content-security" not in joined and "strict-transport" not in joined


def test_generic_cwe_alone_selects_no_specific_recipe() -> None:
    # A bare generic CWE with an unknown title must not pick a specific recipe; it
    # falls back to the category default (matched=False).
    entry, matched = kb.lookup("Some entirely novel wording", cwe="CWE-16", category="web-security")
    assert matched is False
    assert entry is not None and entry.category == "web-security"  # category default


def test_unknown_category_and_title_returns_none() -> None:
    entry, matched = kb.lookup("novel wording", cwe=None, category="no-such-category")
    assert entry is None and matched is False


# --------------------------------------------------------------------------- #
# finding_remediation
# --------------------------------------------------------------------------- #
def test_remediation_prefers_finding_recommendation() -> None:
    r = rm.finding_remediation(
        {"title": "HSTS Header Not Present", "recommendation": "Do the specific thing."}
    )
    assert r["solution"] == "Do the specific thing."


def test_remediation_rejects_caveat_notes_falls_back_to_kb() -> None:
    r = rm.finding_remediation(
        {
            "title": "DNSSEC Not Enabled for Public Domain",
            "applicability_notes": "Evidence is limited; could not confirm.",
        }
    )
    assert r["solution"] and "DNSSEC" in r["solution"]
    assert r["matched"] is True


def test_remediation_splits_verify_with_clause() -> None:
    r = rm.finding_remediation(
        {
            "title": "DNSSEC Not Enabled for Public Domain",
            "applicability_notes": "Enable DNSSEC at your DNS provider. Verify with: dig +dnssec svalbard.ca DNSKEY",
        }
    )
    assert r["solution"].startswith("Enable DNSSEC")
    assert "Verify with" not in r["solution"]
    assert r["validation"] == "dig +dnssec svalbard.ca DNSKEY"


def test_remediation_never_uses_reproducible_steps() -> None:
    f = {
        "title": "Remote Desktop Service Exposed to the Internet",
        "reproducible_steps": "1. curl -sk https://edge/\n2. Observe the response",
    }
    r = rm.finding_remediation(f)
    joined = " ".join(r["steps"])
    assert "curl" not in joined and "Observe the response" not in joined
    assert r["steps"], "exposed-service finding must have KB steps"


def test_remediation_references_include_cwe_and_owasp() -> None:
    r = rm.finding_remediation(
        {"title": "Admin Portal Accepts Default Vendor Credentials", "cwe": "CWE-798"}
    )
    titles = [ref["title"] for ref in r["references"]]
    assert any(t.startswith("CWE-798") for t in titles)


# --------------------------------------------------------------------------- #
# finding_target
# --------------------------------------------------------------------------- #
def test_target_resource_label_never_becomes_host() -> None:
    t = rm.finding_target(
        {"title": "Remote Desktop Service Exposed to the Internet", "affected_asset": "TCP/3389"},
        {"domain": "svalbard.ca"},
    )
    assert t["host"] == "svalbard.ca"
    assert t["resource"] == "TCP/3389"
    assert " " not in (t["host"] or "")  # CSV host never contains a space


def test_target_parses_url_and_keeps_parameter_out_of_path() -> None:
    t = rm.finding_target(
        {
            "title": "Reflected XSS",
            "affected_endpoint": "https://app.svalbard.ca:8443/search",
            "affected_parameter": "q",
        }
    )
    assert t["host"] == "app.svalbard.ca"
    assert t["scheme"] == "https" and t["port"] == 8443
    assert t["path"] == "/search"
    assert t["path"] != "q"  # parameter is never the path


def test_target_host_from_title_qualifier_and_ip_from_ctx() -> None:
    t = rm.finding_target(
        {"title": "Open SMTP Relay Detected — mail.svalbard.ca"},
        {"resolvedHosts": {"mail.svalbard.ca": "203.0.113.25"}},
    )
    assert t["host"] == "mail.svalbard.ca"
    assert t["ipAddress"] == "203.0.113.25"


def test_target_non_http_endpoint_yields_null_url() -> None:
    t = rm.finding_target({"title": "x", "affected_endpoint": "mail.svalbard.ca:25"})
    assert t["url"] is None  # not an http(s) URL


# --------------------------------------------------------------------------- #
# finding_evidence
# --------------------------------------------------------------------------- #
def test_evidence_summary_from_poc_never_description_or_impact() -> None:
    f = {
        "title": "DMARC Record Missing",
        "description": "DESCRIPTION TEXT that must not appear in evidence.",
        "observed_impact": "IMPACT TEXT that must not appear in evidence.",
        "proof_of_concept": {
            "observed_record": "v=DMARC1;p=none",
            "tool": "dns_probe",
            "url": "https://svalbard.ca",
        },
    }
    e = rm.finding_evidence(f)
    assert e["summary"] == "Observed record: v=DMARC1;p=none"
    assert "DESCRIPTION" not in (e["summary"] or "")
    assert "IMPACT" not in (e["summary"] or "")
    assert e["matchedAt"] == "https://svalbard.ca"
    assert e["assessmentMethod"] == ["dns_probe"]


def test_evidence_summary_none_when_no_poc_fields() -> None:
    e = rm.finding_evidence(
        {"title": "x", "description": "just a description", "observed_impact": "impact"}
    )
    assert e["summary"] is None  # never falls back to description/impact


def test_evidence_summary_redacts_secret_on_direct_call() -> None:
    """SEC-REDACT-EVID — the mapper scrubs secrets from the COMPOSED summary itself,
    so even a direct (non-projected) call cannot surface a token sitting in a PoC
    text field the summary reads."""
    f = {
        "title": "x",
        "proof_of_concept": {
            "response_snippet": "Authorization: Bearer SENTINELTOKENVALUE12345",
        },
    }
    e = rm.finding_evidence(f)  # raw_ok defaults True → response_snippet is read
    assert "SENTINELTOKENVALUE12345" not in (e["summary"] or "")
    assert "[REDACTED]" in (e["summary"] or "")


def test_evidence_summary_does_not_over_redact_dmarc_record() -> None:
    """The redaction of the composed summary is idempotent and conservative: a benign
    DMARC observed_record (``p=none`` is not a sensitive param) passes through intact."""
    e = rm.finding_evidence(
        {"title": "x", "proof_of_concept": {"observed_record": "v=DMARC1;p=none"}}
    )
    assert e["summary"] == "Observed record: v=DMARC1;p=none"


# --------------------------------------------------------------------------- #
# text helpers
# --------------------------------------------------------------------------- #
def test_display_confidence_caps_candidate_at_medium() -> None:
    assert (
        rm.display_confidence({"confidence": "likely", "evidence_classification": "candidate"})
        == "medium"
    )
    assert (
        rm.display_confidence({"confidence": "confirmed", "evidence_classification": "validated"})
        == "high"
    )
    assert rm.display_confidence({"confidence": "advisory"}) == "low"


def test_impact_types_from_cwe_then_category() -> None:
    assert rm.impact_types({"title": "x", "cwe": "CWE-798"}) == [
        "Unauthorized Access",
        "Credential Attacks",
    ]
    assert rm.impact_types({"title": "Remote Desktop Exposed to the Internet"}) == [
        "Unauthorized Access"
    ]


def test_short_summary_is_one_sentence() -> None:
    s = rm.short_summary({"description": "First sentence here. Second sentence should be dropped."})
    assert s == "First sentence here."


def test_priority_rationale_is_deterministic_not_impact() -> None:
    r = rm.priority_rationale({"severity": "high", "cvss_score": 7.5})
    assert r == "Prioritised as high severity (risk score 7.5)."
