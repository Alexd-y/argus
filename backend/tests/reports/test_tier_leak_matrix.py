"""No-leak matrix — tiers × rendered files (PROMPT-ragnarok-report-suite §6.4).

Paid / Valhalla-only content must never appear in the rendered *bytes* of a
lower tier, in ANY format. All tier projection happens once in
``classify_for_tier``; the renderers consume only the projected object, so this
parametrizes over (tier × format × document) and asserts the sentinels that mark
paid content are present only where the contract allows.

Covered formats: HTML (×3 documents), JSON, Markdown, CSV. The PDF is rendered
from the same projected object and HTML template, so a clean HTML byte stream
implies a clean PDF (and PDF text extraction needs poppler, which is not a test
dependency). The JSON gating itself is proven in ``test_ragnarok_json_schema``;
this extends the same guarantees across every human/machine format.
"""

from __future__ import annotations

import pytest
from src.api.schemas import Finding
from src.reports.bundle_enqueue import REPORT_DOCUMENTS
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_csv import render_findings_csv
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import render_ragnarok_json_str
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

# Sentinels whose tier gating is already proven for JSON in
# test_ragnarok_json_schema.test_no_raw_proof_leak_below_valhalla — here the same
# fixture is rendered across every format.
RAW_PROOF_SENTINELS = (
    "SENTINEL-RAW-REQUEST",
    "SENTINEL-RAW-RESPONSE",
    "SENTINEL-VERIFY-CMD",
    "SENTINEL-REPRO-STEP",
)
PLAINTEXT_SECRET = "Sup3rSecretPlain99"  # raw plaintext — redacted at every tier

_TIERS = {
    "midgard": ReportTier.MIDGARD,
    "asgard": ReportTier.ASGARD,
    "valhalla": ReportTier.VALHALLA,
}


def _leaky_report() -> ReportData:
    """A report carrying raw proof on a critical finding + a plaintext dark-web
    secret — all of which are Valhalla-only / always-redacted."""
    return ReportData(
        report_id="r-leak",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=1, medium=1, low=1, info=1),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="Critical RDP exposed to the internet",
                description="Paid detailed description. " * 4,
                cwe="CWE-16",
                cvss=9.8,
                recommendation="Restrict RDP and apply hardening.",
                raw_request="GET /SENTINEL-RAW-REQUEST HTTP/1.1",
                raw_response="HTTP/1.1 200 SENTINEL-RAW-RESPONSE",
                verification_command="curl --SENTINEL-VERIFY-CMD https://x.test",
                reproducible_steps="1. SENTINEL-REPRO-STEP then observe",
                proof_of_concept={"reproducer": "curl --SENTINEL-VERIFY-CMD https://x.test"},
            ),
            Finding(finding_id="idh", severity="high", title="High missing CSP header",
                    description="d", recommendation="Add a strict CSP."),
            Finding(finding_id="idm", severity="medium", title="Medium verbose errors",
                    description="d", recommendation="Disable stack traces."),
            Finding(finding_id="idl", severity="low", title="Low cookie flags",
                    description="d", recommendation="Set Secure/HttpOnly."),
            Finding(finding_id="idi", severity="info", title="Info server banner",
                    description="d", recommendation="Suppress the banner."),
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
                    "secret": PLAINTEXT_SECRET,
                    "severity": "critical",
                }
            ],
        },
    )


def _render_all_formats(tier: str) -> dict[str, str]:
    """Render every human/machine text format of a tier from one projected object."""
    projected = classify_for_tier(_leaky_report(), _TIERS[tier])
    ctx = {"domain": "x.test"}
    out: dict[str, str] = {
        "json": render_ragnarok_json_str(projected, tier=tier, context=ctx),
        "md": render_markdown(projected, tier=tier, context=ctx),
        "csv": render_findings_csv(projected, tier=tier, context=ctx),
    }
    for doc in REPORT_DOCUMENTS:
        out[f"html:{doc}"] = render_document_html(projected, tier=tier, document=doc, context=ctx)
    return out


@pytest.mark.parametrize("tier", ["midgard", "asgard"])
def test_no_raw_proof_leak_in_any_format(tier: str) -> None:
    """Raw request/response, verification command and reproduction steps are
    Valhalla-only — absent from every rendered byte stream below Valhalla."""
    rendered = _render_all_formats(tier)
    for fmt, blob in rendered.items():
        for sentinel in RAW_PROOF_SENTINELS:
            assert sentinel not in blob, f"{sentinel} leaked into {tier}/{fmt}"


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_plaintext_secret_never_rendered_raw(tier: str) -> None:
    """A plaintext dark-web secret is redacted at EVERY tier (reference masks it,
    e.g. ``Su••••••••23``); the raw value appears in no format at any tier."""
    rendered = _render_all_formats(tier)
    for fmt, blob in rendered.items():
        assert PLAINTEXT_SECRET not in blob, f"plaintext secret leaked into {tier}/{fmt}"


def test_valhalla_carries_raw_proof() -> None:
    """Positive control: Valhalla IS allowed the raw proof — so the matrix above
    proves gating, not merely that the sentinels were never rendered anywhere."""
    rendered = _render_all_formats("valhalla")
    joined = "\n".join(rendered.values())
    # At least the raw request/response survive projection into the Valhalla bytes.
    assert "SENTINEL-RAW-REQUEST" in joined
    assert "SENTINEL-RAW-RESPONSE" in joined


def test_midgard_locks_non_teaser_remediation() -> None:
    """Midgard shows exactly one teaser finding in full; the others are Locked
    (no remediation prose). The non-teaser recommendations must not all leak."""
    rendered = _render_all_formats("midgard")
    # Four distinct recommendation sentences exist across five findings; at most
    # the single teaser's remediation may appear in the Midgard JSON remediation.
    import json as _json

    doc = _json.loads(rendered["json"])
    full = [f for f in doc["findings"] if not f["metadata"]["labels"]["locked"]]
    locked = [f for f in doc["findings"] if f["metadata"]["labels"]["locked"]]
    assert len(full) == 1, "Midgard must expose exactly one teaser finding"
    assert len(locked) == 4
    for f in locked:
        assert f["remediation"] is None
