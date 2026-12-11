"""Client-facing redaction for canonical renderers (C-29).

A canonical report format is a client deliverable and must never carry an internal
MinIO storage key (``<tenant-uuid>/<scan-uuid>/.../<uuid>.json``) — that leaks the
tenant/scan ids and the internal object layout. The immutable snapshot keeps the real
key for internal consumers (the evidence gate, the artifact ledger, the verification
kit); only the *rendered* output is redacted, and every format applies the SAME
transform so cross-format parity holds.

The pattern is imported from :mod:`src.reports.report_content_parity` so the redaction
removes exactly what the C-29 parity check flags — the two can never drift apart.
"""

from __future__ import annotations

from src.evidence.redaction import RedactionSpec, Redactor, default_specs
from src.reports.report_content_parity import _INTERNAL_PATH_RE


def redact_internal_paths(text: str) -> str:
    """Replace each leaked internal storage path with its basename.

    ``<tenant>/<scan>/poc/<uuid>.json`` → ``<uuid>.json`` (no slash → no longer matches
    C-29). A bare id, an opaque ``E-001`` evidence id, or a plain URL is left untouched.
    Idempotent and safe to apply to any format's final string (JSON values, XML/HTML
    text and attributes all keep valid shorter strings).
    """
    if not text:
        return text
    return _INTERNAL_PATH_RE.sub(lambda m: m.group(0).rsplit("/", 1)[-1], text)


# F0.5 / CRIT-REDACT-03 — the Ragnarøk renderers print evidence (raw_request /
# raw_response / PoC ``extracted``) that, once PIPE-FIND-02 populates those fields,
# can carry the tester's own session cookies, bearer/basic tokens and API keys.
# Redact ONCE, in the tier projection (``tier_classifier._sanitise_finding``), over
# every tier. Wraps the always-on evidence redactor (bearer, cookie, Set-Cookie, JWT,
# AWS/GitHub/Slack/OpenAI key, PEM private key, password k/v, password-in-URL) and
# adds the header/scheme/query-param rules the Ragnarøk HTTP proof block needs.
_EVIDENCE_EXTRA_SPECS: tuple[RedactionSpec, ...] = (
    # Authorization with ANY scheme (Basic/Token/Digest/…), not only Bearer.
    RedactionSpec(
        name="authorization_header",
        pattern=r"(?i)Authorization:[ \t]*[^\r\n]+",
        replacement=b"[REDACTED]",
    ),
    RedactionSpec(
        name="x_api_key_header",
        pattern=r"(?i)X-Api-Key:[ \t]*[^\r\n]+",
        replacement=b"[REDACTED]",
    ),
    RedactionSpec(
        name="x_auth_token_header",
        pattern=r"(?i)X-Auth-Token:[ \t]*[^\r\n]+",
        replacement=b"[REDACTED]",
    ),
    # token|key|secret|sig|apikey|password query parameters.
    RedactionSpec(
        name="sensitive_query_param",
        pattern=r"(?i)(?:token|key|secret|sig|apikey|api_key|password)=[^\s&\"'#]+",
        replacement=b"[REDACTED]",
    ),
)
_EVIDENCE_REDACTOR = Redactor(tuple(default_specs()) + _EVIDENCE_EXTRA_SPECS)


def redact_evidence_text(text: str | None) -> str | None:
    """Redact secrets from an evidence string (idempotent, UTF-8 round-tripped).

    Leaves non-string input untouched. Applies the always-on secret redactor plus
    the Authorization/X-Api-Key/X-Auth-Token header and sensitive-query-parameter
    rules, replacing matches with a fixed marker so the exact value never leaks.
    """
    if not text or not isinstance(text, str):
        return text
    try:
        out = _EVIDENCE_REDACTOR.redact(text.encode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001 — redaction must never crash the renderer
        return text
    return out.content.decode("utf-8", errors="replace")
