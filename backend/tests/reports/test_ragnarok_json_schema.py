"""ragnarok 2.1.0 JSON export — schema validity, tier gating, secret redaction (§4.1)."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_json import (
    build_ragnarok_json,
    canonical_document,
    load_schema,
    redact_secret,
)
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_SAMPLE = (
    Path(__file__).resolve().parents[2].parent
    / "docs"
    / "develop"
    / "report-design-reference"
    / "sample_report.json"
)


@pytest.fixture(scope="module")
def schema() -> dict:
    return load_schema()


@pytest.fixture(scope="module")
def validator(schema: dict) -> jsonschema.Draft202012Validator:
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def test_reference_sample_validates(validator: jsonschema.Draft202012Validator) -> None:
    sample = json.loads(_SAMPLE.read_text(encoding="utf-8"))
    errors = sorted(validator.iter_errors(sample), key=lambda e: list(e.path))
    assert errors == [], [f"{list(e.path)}: {e.message}" for e in errors[:10]]


def _f(fid: str, severity: str, title: str) -> Finding:
    return Finding(
        finding_id=fid,
        severity=severity,
        title=title,
        description="Detailed paid description of the weakness. " * 6,
        cwe="CWE-16",
        cvss=6.1,
        recommendation="Restrict access and apply hardening.",
        proof_of_concept={"reproducer": "curl https://x.test"},
    )


def _report_data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            _f("id-crit", "critical", "Critical RDP exposed to the internet"),
            _f("id-high", "high", "High missing CSP header"),
            _f("id-med", "medium", "Medium verbose errors"),
        ],
        technologies=[],
        dark_web_monitoring={
            "monitored": True,
            "query": "x.test",
            "summary": {"accounts": 1, "sources": 1, "plaintext": 1, "hashed": 0},
            "exposures": [
                {
                    "id": "DW-1",
                    "identity": "admin@x.test",
                    "identityKind": "email",
                    "source": "combo list",
                    "secretKind": "plaintext",
                    "secret": "Sup3rSecret23",
                    "severity": "critical",
                }
            ],
        },
    )


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_every_tier_validates(tier: str, validator: jsonschema.Draft202012Validator) -> None:
    rt = {
        "midgard": ReportTier.MIDGARD,
        "asgard": ReportTier.ASGARD,
        "valhalla": ReportTier.VALHALLA,
    }[tier]
    projected = classify_for_tier(_report_data(), rt)
    ctx = {"subdomains": {"target": "x.test", "discovered": 2, "method": ["ct"], "hosts": []}}
    # The schema constrains the CANONICAL export (sample shape + the single ``argus``
    # extension), not the rich rendering document.
    doc = canonical_document(build_ragnarok_json(projected, tier=tier, context=ctx))
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    assert errors == [], [f"{list(e.path)}: {e.message}" for e in errors[:10]]


def test_midgard_gating_and_locked_labels() -> None:
    projected = classify_for_tier(_report_data(), ReportTier.MIDGARD)
    doc = build_ragnarok_json(projected, tier="midgard")
    assert doc["frameworks"] == []  # compliance is a paid section
    assert doc["subdomains"] is None  # subdomain appendix is Valhalla-only
    locked = [f for f in doc["findings"] if f["metadata"]["labels"]["locked"]]
    full = [f for f in doc["findings"] if not f["metadata"]["labels"]["locked"]]
    assert len(full) == 1 and len(locked) == 2
    for f in locked:
        assert f["evidence"] is None
        assert f["remediation"] is None
        assert f["ragnarok"]["description"] is None
        # header essentials still present
        assert f["ragnarok"]["weaknessId"].startswith("RGN-")
        assert f["ragnarok"]["riskScore"] >= 0


def test_asgard_has_frameworks_and_no_secret() -> None:
    # DES-ES-14 / TIER-ASG-03 — Continuous (asgard) keeps the exposure identity and
    # frameworks but NEVER a secret value (masked or not); the secret column is Full
    # Surface (valhalla) only.
    projected = classify_for_tier(_report_data(), ReportTier.ASGARD)
    doc = build_ragnarok_json(projected, tier="asgard")
    assert [fw["id"] for fw in doc["frameworks"]] == ["iso27001", "soc2"]
    assert doc["darkWeb"] is not None
    exposure = doc["darkWeb"]["exposures"][0]
    assert exposure["secret"] is None
    assert exposure["algorithm"] is None
    # A plaintext exposure drops its secretKind on Continuous; a hashed one keeps it.
    assert exposure["secretKind"] != "plaintext"
    assert exposure["identity"]  # identity still surfaced


def test_valhalla_keeps_redacted_secret() -> None:
    # Positive control: Full Surface still renders the masked secret.
    projected = classify_for_tier(_report_data(), ReportTier.VALHALLA)
    doc = build_ragnarok_json(projected, tier="valhalla")
    secret = doc["darkWeb"]["exposures"][0]["secret"]
    assert secret is not None
    assert "Sup3rSecret23" not in secret
    assert "•" in secret


def test_valhalla_subdomains_present() -> None:
    projected = classify_for_tier(_report_data(), ReportTier.VALHALLA)
    doc = build_ragnarok_json(
        projected,
        tier="valhalla",
        context={
            "subdomains": {"target": "x.test", "discovered": 2, "method": ["ct"], "hosts": []}
        },
    )
    assert doc["subdomains"] is not None
    assert doc["subdomains"]["discovered"] == 2
    # every finding full → evidence + remediation present
    for f in doc["findings"]:
        assert f["metadata"]["labels"]["locked"] is False


def test_no_raw_proof_leak_below_valhalla() -> None:
    """Raw request/response, PoC and verification commands are Valhalla-only; they
    must not appear in rendered Midgard/Asgard JSON bytes (leak contract §6.4)."""
    import json as _json

    raw_req = "GET /SENTINEL-RAW-REQUEST HTTP/1.1"
    raw_resp = "HTTP/1.1 200 SENTINEL-RAW-RESPONSE"
    vcmd = "curl --SENTINEL-VERIFY https://x.test"
    data = ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="Critical RDP exposed to the internet",
                description="d",
                raw_request=raw_req,
                raw_response=raw_resp,
                verification_command=vcmd,
                reproducible_steps="1. SENTINEL-STEP",
                proof_of_concept={"reproducer": vcmd},
            )
        ],
        technologies=[],
    )
    for tier, rt in (
        ("midgard", ReportTier.MIDGARD),
        ("asgard", ReportTier.ASGARD),
    ):
        blob = _json.dumps(build_ragnarok_json(classify_for_tier(data, rt), tier=tier))
        for sentinel in (
            "SENTINEL-RAW-REQUEST",
            "SENTINEL-RAW-RESPONSE",
            "SENTINEL-VERIFY",
            "SENTINEL-STEP",
        ):
            assert sentinel not in blob, f"{sentinel} leaked into {tier}"
    # Valhalla is allowed to carry the raw proof.
    vblob = _json.dumps(
        build_ragnarok_json(classify_for_tier(data, ReportTier.VALHALLA), tier="valhalla")
    )
    assert "SENTINEL-RAW-REQUEST" in vblob


def test_status_open_and_severity_parity(
    validator: jsonschema.Draft202012Validator,
) -> None:
    """MAP-STAT-17 — status comes from lifecycle (open may differ from total), a
    non-canonical severity is coerced into the enum, and sum(bySeverity) == total."""
    data = ReportData(
        report_id="r-stat",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            Finding(
                finding_id="s-open",
                severity="critical",
                title="Admin portal exposed",
                description="d",
                lifecycle="open",
                affected_endpoint="https://x.test/admin",
            ),
            Finding(
                finding_id="s-fixed",
                severity="high",
                title="Legacy TLS retired",
                description="d",
                lifecycle="fixed",
                affected_endpoint="https://x.test/tls",
            ),
            Finding(
                finding_id="s-dup",
                severity="unknown",  # non-canonical → coerced to info
                title="Odd finding",
                description="d",
                lifecycle="accepted_risk",
                dedup_status="duplicate",
                affected_endpoint="https://x.test/odd",
            ),
        ],
        technologies=[],
    )
    projected = classify_for_tier(data, ReportTier.VALHALLA)
    doc = canonical_document(
        build_ragnarok_json(projected, tier="valhalla", context={"domain": "x.test"})
    )
    validator.validate(doc)  # non-canonical severity must not break the enum
    assert doc["summary"]["total"] == 3
    assert doc["summary"]["open"] == 1  # only the lifecycle=open finding
    by = doc["summary"]["bySeverity"]
    assert sum(by.values()) == doc["summary"]["total"]
    assert by["info"] == 1  # the 'unknown' severity landed in info, not dropped
    statuses = {f["id"]: f["ragnarok"]["status"] for f in doc["findings"]}
    assert statuses == {"s-open": "open", "s-fixed": "fixed", "s-dup": "accepted_risk"}
    dup = next(f for f in doc["findings"] if f["id"] == "s-dup")
    assert dup["ragnarok"]["isDuplicate"] is True


def test_redact_secret_forms() -> None:
    assert redact_secret("5baa61e4c9b93f3f1234", "hash").endswith("…")
    assert redact_secret("Sup3rSecret23", "plaintext") == "Su••••••••23"
    assert redact_secret("short", "plaintext") == "••••••••"  # short → fully masked
    assert redact_secret(None) is None


def test_redact_secret_idempotent_on_source_redacted() -> None:
    """VAL-DW-26 — a value the source already redacted/truncated is returned
    verbatim so the Valhalla output matches the reference PDF byte-for-byte."""
    # The seven reference-sample forms (sample_report.json darkWeb.exposures).
    already = [
        ("5baa61e4c9b93f3f…", "hash"),
        ("Sp••••••••23", "plaintext"),
        ("$P$Bp.ZDNMM98…", "hash"),
        ("$2y$10$N9qo8uIO…", "hash"),
        ("Ba••••••2019", "plaintext"),
        ("b1b3773a05c0ed01…", "hash"),
        ("de••••••!", "plaintext"),
    ]
    for value, kind in already:
        assert redact_secret(value, kind) == value, value


def test_redact_secret_still_masks_raw_values() -> None:
    """VAL-DW-26 — the idempotency test is strict: a raw plaintext (even one that
    ends with an ellipsis or carries a stray bullet) and a raw 40-char hash are
    still masked; the 16-char raw-hash prefix matches the reference PDF."""
    assert redact_secret("S3cr3tPlainText99", "plaintext") == "S3••••••••99"
    assert redact_secret("mypassword…", "plaintext") == "my••••••••d…"
    assert redact_secret("ab•cdefghij", "plaintext") == "ab••••••••ij"
    raw_hash = "5baa61e4c9b93f3f3a8d4c2e1f0b9a8d4c2e1f0b"  # 40 hex, no ellipsis
    masked = redact_secret(raw_hash, "hash")
    assert masked == "5baa61e4c9b93f3f…"  # 16-char prefix (not 12)
    assert raw_hash not in masked
