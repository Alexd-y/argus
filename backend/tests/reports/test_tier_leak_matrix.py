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

# F0.5 / CRIT-REDACT-03 — secret sentinels placed in HTTP proof / extracted results.
# Redacted ONCE in the projection, so they are absent from EVERY tier × file (incl.
# Valhalla, which renders the proof but with the secret value redacted).
SECRET_SENTINELS = (
    "SENTINELBEARERTOKEN",  # Authorization: Bearer
    "SENTINELCOOKIEVALUE",  # Cookie: session=
    "SENTINELSETCOOKIEVALUE",  # Set-Cookie
    "AKIASENTINELKEY00000",  # AWS access key id (AKIA + 16)
)
# Internal object key (tenant-UUID-prefixed) — stripped to its basename by
# redact_internal_paths, so the slashed form never leaks.
INTERNAL_KEY_PREFIX = "00000000-0000-0000-0000-000000000001/"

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
                affected_asset="HOST-idc.internal",
                affected_endpoint="https://HOST-idc.internal/rdp",
                raw_request=(
                    "GET /SENTINEL-RAW-REQUEST HTTP/1.1\r\n"
                    "Authorization: Bearer SENTINELBEARERTOKEN\r\n"
                    "Cookie: session=SENTINELCOOKIEVALUE\r\n"
                ),
                raw_response=(
                    "HTTP/1.1 200 SENTINEL-RAW-RESPONSE\r\n"
                    "Set-Cookie: sid=SENTINELSETCOOKIEVALUE\r\n"
                ),
                verification_command="curl --SENTINEL-VERIFY-CMD https://x.test",
                reproducible_steps="1. SENTINEL-REPRO-STEP then observe",
                proof_of_concept={
                    "reproducer": "curl --SENTINEL-VERIFY-CMD https://x.test",
                    "extracted": [
                        "AKIASENTINELKEY00000",
                        INTERNAL_KEY_PREFIX
                        + "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/poc/SENTINELKEY.json",
                    ],
                },
            ),
            Finding(
                finding_id="idh",
                severity="high",
                title="High missing CSP header",
                description="d",
                recommendation="Add a strict CSP.",
                affected_asset="HOST-idh.internal",
                affected_endpoint="https://HOST-idh.internal/",
            ),
            Finding(
                finding_id="idm",
                severity="medium",
                title="Medium verbose errors",
                description="d",
                recommendation="Disable stack traces.",
                affected_asset="HOST-idm.internal",
                affected_endpoint="https://HOST-idm.internal/err",
            ),
            Finding(
                finding_id="idl",
                severity="low",
                title="Low cookie flags",
                description="d",
                recommendation="Set Secure/HttpOnly.",
                affected_asset="HOST-idl.internal",
                affected_endpoint="https://HOST-idl.internal/c",
            ),
            Finding(
                finding_id="idi",
                severity="info",
                title="Info server banner",
                description="d",
                recommendation="Suppress the banner.",
                affected_asset="HOST-idi.internal",
                affected_endpoint="https://HOST-idi.internal/b",
            ),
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


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_secrets_in_evidence_redacted_in_every_format(tier: str) -> None:
    """F0.5 / CRIT-REDACT-03 — a session cookie, bearer token, Set-Cookie value or
    AWS key sitting in the HTTP proof / extracted results is redacted ONCE in the
    projection, so the raw value appears in no format at any tier (Valhalla renders
    the proof block but with the secret redacted)."""
    rendered = _render_all_formats(tier)
    for fmt, blob in rendered.items():
        for sentinel in SECRET_SENTINELS:
            assert sentinel not in blob, f"secret {sentinel} leaked into {tier}/{fmt}"


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_internal_object_key_stripped_in_every_format(tier: str) -> None:
    """The tenant-UUID-prefixed internal storage key is reduced to its basename by
    redact_internal_paths, so the slashed internal path never leaks (C-29)."""
    rendered = _render_all_formats(tier)
    for fmt, blob in rendered.items():
        assert INTERNAL_KEY_PREFIX not in blob, f"internal key leaked into {tier}/{fmt}"


#: SEC-REDACT-URL — a token query-param value and a URL userinfo password that sit
#: in the affected URL (``affected_endpoint`` / PoC url keys). These feed the card's
#: Affected Asset line, ``matchedAt`` and the CSV endpoint column; both must be
#: redacted at projection so no format at any tier prints them.
URL_SECRET_SENTINELS = (
    "SENTINELURLTOKEN0000",  # ?token=…
    "SENTINELURLPASSWORD0",  # https://user:…@host
)


def _url_secret_report() -> ReportData:
    return ReportData(
        report_id="r-url",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="idu",
                severity="critical",
                title="Admin endpoint exposed",
                description="d",
                recommendation="Restrict access.",
                affected_asset="x.test",
                affected_endpoint="https://x.test/admin?token=SENTINELURLTOKEN0000",
                proof_of_concept={
                    "affected_url": "https://x.test/admin?token=SENTINELURLTOKEN0000",
                    "request_url": "https://admin:SENTINELURLPASSWORD0@x.test/admin",
                    "observed_record": "HTTP 200 admin panel reachable",
                },
            ),
        ],
        technologies=[],
    )


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_url_secrets_redacted_in_every_format(tier: str) -> None:
    """SEC-REDACT-URL — a secret carried in the affected URL (token query param or
    userinfo password) is redacted ONCE at projection, so it leaks into no format at
    any tier even though the URL itself is customer-facing detail."""
    projected = classify_for_tier(_url_secret_report(), _TIERS[tier])
    ctx = {"domain": "x.test"}
    rendered: dict[str, str] = {
        "json": render_ragnarok_json_str(projected, tier=tier, context=ctx),
        "md": render_markdown(projected, tier=tier, context=ctx),
        "csv": render_findings_csv(projected, tier=tier, context=ctx),
    }
    for doc in REPORT_DOCUMENTS:
        rendered[f"html:{doc}"] = render_document_html(
            projected, tier=tier, document=doc, context=ctx
        )
    for fmt, blob in rendered.items():
        for sentinel in URL_SECRET_SENTINELS:
            assert sentinel not in blob, f"url secret {sentinel} leaked into {tier}/{fmt}"


def test_valhalla_proof_survives_but_redacted() -> None:
    """Positive control for redaction: Valhalla DOES render the HTTP proof (so the
    redaction test proves gating, not mere absence), but the secret value is gone."""
    rendered = _render_all_formats("valhalla")
    joined = "\n".join(rendered.values())
    assert "SENTINEL-RAW-REQUEST" in joined  # the proof block is rendered…
    assert "SENTINELBEARERTOKEN" not in joined  # …but the bearer token is redacted


#: SEC-REDACT-EVID — raw request/response material and a response snippet carrying a
#: secret, placed in the PoC with NO parsed observed_record. The evidence summary mapper
#: composes a "<req> returned <resp>" sentence from this raw material; that sentence and
#: the raw snippet are deep proof — Full-Surface-only — and the snippet secret is scrubbed
#: at projection for every tier.
EVID_RAW_SENTINELS = (
    "SENTINEL-EVID-REQ",  # raw request line → summary sentence
    "SENTINEL-EVID-RESP",  # raw response line → summary sentence
    "SENTINEL-EVID-SNIPPET",  # response_snippet body → summary fallback
)
EVID_SNIPPET_SECRET = "SENTINELEVIDSNIPPETSECRET"  # Set-Cookie value inside the snippet


def _evidence_raw_report() -> ReportData:
    return ReportData(
        report_id="r-evid",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="ide",
                severity="critical",
                title="Admin endpoint reachable",
                description="d",
                cvss=9.1,
                recommendation="Restrict access.",
                affected_asset="x.test",
                affected_endpoint="https://x.test/admin",
                proof_of_concept={
                    "request": "GET /SENTINEL-EVID-REQ HTTP/1.1",
                    "response": "HTTP/1.1 200 SENTINEL-EVID-RESP",
                    "response_snippet": (
                        "SENTINEL-EVID-SNIPPET set-cookie: sid=" + EVID_SNIPPET_SECRET
                    ),
                    "tool": "probe",
                },
            ),
        ],
        technologies=[],
    )


def _render_evidence_formats(tier: str) -> dict[str, str]:
    projected = classify_for_tier(_evidence_raw_report(), _TIERS[tier])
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
def test_raw_evidence_summary_withheld_below_valhalla(tier: str) -> None:
    """SEC-REDACT-EVID — the evidence summary composed from raw request/response /
    response-snippet material is Full-Surface-only; none of that raw text reaches any
    rendered byte stream below Full Surface (even for a full-detail critical card)."""
    rendered = _render_evidence_formats(tier)
    for fmt, blob in rendered.items():
        for sentinel in EVID_RAW_SENTINELS:
            assert sentinel not in blob, f"{sentinel} leaked into {tier}/{fmt}"


def test_raw_evidence_summary_present_at_valhalla() -> None:
    """Positive control: Full Surface DOES compose the summary from the raw
    request/response material, so the gating test proves gating, not mere absence."""
    rendered = _render_evidence_formats("valhalla")
    joined = "\n".join(rendered.values())
    assert "SENTINEL-EVID-REQ" in joined
    assert "SENTINEL-EVID-RESP" in joined


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_evidence_snippet_secret_redacted_in_every_format(tier: str) -> None:
    """SEC-REDACT-EVID — a secret carried in the PoC ``response_snippet`` (a field the
    evidence summary reads) is scrubbed ONCE at projection, so the raw value appears in
    no format at any tier, Full Surface included."""
    rendered = _render_evidence_formats(tier)
    for fmt, blob in rendered.items():
        assert EVID_SNIPPET_SECRET not in blob, f"snippet secret leaked into {tier}/{fmt}"


def test_locked_finding_target_absent_in_midgard() -> None:
    """F0.4 / MISS-LOCKED-TARGET-02 / TIER-MID-05 — a LOCKED (Overview non-teaser)
    finding leaks no affected host / URL in ANY of the nine Midgard files."""
    import json as _json

    rendered = _render_all_formats("midgard")
    doc = _json.loads(rendered["json"])
    # F5.1 — per-finding visibility lives under the single ``argus`` extension key.
    vis = doc["argus"]["findings"]
    locked_ids = {fid for fid, m in vis.items() if m.get("locked")}
    assert locked_ids, "fixture must produce at least one locked finding"
    for fid in locked_ids:
        host = f"HOST-{fid}.internal"
        for fmt, blob in rendered.items():
            assert host not in blob, f"locked target {host} leaked into midgard/{fmt}"


@pytest.mark.parametrize("tier", ["midgard", "asgard"])
def test_dark_web_secret_and_plaintext_kind_absent(tier: str) -> None:
    """DES-ES-14 / TIER-ASG-03 — below Full Surface, a dark-web exposure shows no
    secret value (masked or not) and no ``plaintext`` secret kind in any file.

    (The word ``plaintext`` legitimately appears in the summary count line
    "N plaintext, M hashed" — we check the exposure's ``secretKind`` FIELD, not
    the count word.)"""
    import json as _json

    rendered = _render_all_formats(tier)
    # The fixture's plaintext secret masks to ``Su••••••••99`` on Valhalla; neither
    # the raw nor the masked fragment may appear below Full Surface.
    masked_fragment = PLAINTEXT_SECRET[:2] + "•"
    for fmt, blob in rendered.items():
        assert PLAINTEXT_SECRET not in blob, f"raw secret leaked into {tier}/{fmt}"
        assert masked_fragment not in blob, f"masked secret leaked into {tier}/{fmt}"

    doc = _json.loads(rendered["json"])
    for exposure in (doc.get("darkWeb") or {}).get("exposures", []):
        assert exposure.get("secret") is None, f"{tier} exposure keeps a secret value"
        assert exposure.get("secretKind") != "plaintext", f"{tier} keeps plaintext secretKind"


def test_midgard_locks_non_teaser_remediation() -> None:
    """Midgard shows exactly one teaser finding in full; the others are Locked
    (no remediation prose). The non-teaser recommendations must not all leak."""
    rendered = _render_all_formats("midgard")
    # Four distinct recommendation sentences exist across five findings; at most
    # the single teaser's remediation may appear in the Midgard JSON remediation.
    import json as _json

    doc = _json.loads(rendered["json"])
    vis = doc["argus"]["findings"]
    full = [f for f in doc["findings"] if not vis.get(f["id"], {}).get("locked")]
    locked = [f for f in doc["findings"] if vis.get(f["id"], {}).get("locked")]
    assert len(full) == 1, "Midgard must expose exactly one teaser finding"
    assert len(locked) == 4
    for f in locked:
        assert f["remediation"] is None
