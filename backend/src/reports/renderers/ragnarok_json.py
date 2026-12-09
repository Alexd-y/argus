"""Ragnarøk machine export (schema 2.1.0) — PROMPT-ragnarok-report-suite §4.1.

Builds the canonical ``ragnarok`` JSON from a tier-projected :class:`ReportData`.
Every value comes from the projected data or ``ragnarok_mapping``; nothing is
invented. Tier gating is read from ``data.finding_visibility`` and the tier:

* fields a tier does not grant are emitted as ``null`` (objects) / ``[]`` (lists);
* locked findings carry ``metadata.labels.locked = true`` and null paid blocks;
* ``raw`` is always ``null`` except Valhalla;
* ``darkWeb.exposures[].secret`` is always redacted.

Validated against ``schema/ragnarok-2.1.0.schema.json`` in tests.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.reports import ragnarok_mapping as rm
from src.reports.generators import ReportData
from src.reports.renderers._redact import redact_internal_paths
from src.reports.tier_classifier import VISIBILITY_FULL, VISIBILITY_LOCKED

#: Brand default used as the source name on a LOCKED finding so the detecting tool
#: never leaks on the free tier. The live value comes from ``ctx["brand"]``
#: (F1.6); this default is the product name, never the internal codename.
_BRAND_SOURCE_NAME = "Ragnarøk"

#: All-null target block emitted for a LOCKED finding — the affected host / IP / URL
#: is the paid writeup's location and MUST NOT appear in any free-tier format.
_NULL_TARGET: dict[str, Any] = {
    "assetId": None,
    "host": None,
    "hostname": None,
    "ipAddress": None,
    "port": None,
    "protocol": None,
    "scheme": None,
    "url": None,
    "path": None,
    "resource": None,
}

SCHEMA_VERSION = "2.1.0"
_ASSESSMENT_TYPE = "external-compliance-control-assessment"
_TIERS_WITH_COMPLIANCE = frozenset({"asgard", "valhalla"})
_TIERS_WITH_SUBDOMAINS = frozenset({"valhalla"})
_SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schema" / "ragnarok-2.1.0.schema.json"

_NOT_ASSESSED = "Not assessed"


def load_schema() -> dict[str, Any]:
    """Load the bundled JSON Schema (for validation in tests / callers)."""
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


def _g(f: Any, name: str, default: Any = None) -> Any:
    if isinstance(f, dict):
        return f.get(name, default)
    return getattr(f, name, default)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def redact_secret(secret: str | None, kind: str | None = None) -> str | None:
    """Mask a leaked secret the same way the PDF does (never full plaintext).

    Hashes keep a readable prefix then an ellipsis (``5baa61e4c9b9…``); anything
    else shows the first two chars, bullets, and the last two (``Sp••••••••23``).
    """
    if not secret:
        return secret
    s = str(secret)
    if (kind or "").strip().lower() in ("hash", "hashed"):
        # A hash is a one-way digest, not the plaintext secret; the reference shows
        # a short prefix. Only reveal a prefix for a clearly-hash-length value.
        return f"{s[:12]}…" if len(s) >= 16 else "••••••••"
    # Plaintext: fully mask anything short; for longer values show at most 2 lead +
    # 2 trail with a FIXED bullet run so the exact length is never disclosed
    # (matches the reference form ``Sp••••••••23``).
    if len(s) < 10:
        return "••••••••"
    return f"{s[:2]}{'•' * 8}{s[-2:]}"


# --------------------------------------------------------------------------- #
# Finding block builders
# --------------------------------------------------------------------------- #
def _target_block(f: Any) -> dict[str, Any]:
    host = _g(f, "affected_asset") or _g(f, "affected_endpoint")
    return {
        "assetId": _g(f, "asset_id"),
        "host": host,
        "hostname": host,
        "ipAddress": _g(f, "ip_address"),
        "port": _g(f, "port"),
        "protocol": _g(f, "protocol"),
        "scheme": _g(f, "scheme"),
        "url": _g(f, "affected_endpoint"),
        "path": _g(f, "affected_parameter"),
        "resource": _g(f, "affected_asset"),
    }


def _classification_block(f: Any, *, with_frameworks: bool) -> dict[str, Any]:
    cwe = _g(f, "cwe")
    cve = _g(f, "cve")
    owasp = _g(f, "owasp_category")
    return {
        "owasp": _as_list(owasp),
        "cwe": _as_list(cwe),
        "wasc": [],
        "cve": _as_list(cve),
        "tags": _as_list(_g(f, "tags")),
        "frameworkMappings": rm.framework_mappings(f) if with_frameworks else None,
        "impactTypes": _as_list(_g(f, "observed_impact")) if _g(f, "observed_impact") else [],
    }


def _evidence_block(f: Any, *, raw_ok: bool) -> dict[str, Any]:
    """Evidence block. Raw request/response and tool-extracted results are deep
    proof — Valhalla-only (``raw_ok``). Asgard / Midgard-teaser get the safe
    summary fields only (never raw_request/raw_response/proof_of_concept)."""
    poc = _g(f, "proof_of_concept") or {}
    return {
        "summary": _g(f, "observed_impact") or _g(f, "description"),
        "matcher": _g(f, "title"),
        "matchedAt": _g(f, "affected_asset") or _g(f, "affected_endpoint"),
        "parameter": _g(f, "affected_parameter"),
        "extractedResults": _as_list(poc.get("extracted") if isinstance(poc, dict) else None)
        if raw_ok
        else [],
        "http": [b for b in (_g(f, "raw_request"), _g(f, "raw_response")) if b] if raw_ok else [],
        "assessmentMethod": _as_list(_g(f, "tool_name")) if _g(f, "tool_name") else [],
    }


def _remediation_block(f: Any, *, steps_ok: bool) -> dict[str, Any]:
    """Remediation block. Numbered step lists + raw verification commands are
    Valhalla-only (``steps_ok``); Asgard gets the solution paragraph + a safe
    (acceptance-criteria) validation line, never a raw command."""
    steps_raw = _g(f, "reproducible_steps") or ""
    steps = (
        [s.strip() for s in str(steps_raw).splitlines() if s.strip()]
        if (steps_raw and steps_ok)
        else []
    )
    validation = _g(f, "acceptance_criteria")
    if steps_ok and not validation:
        validation = _g(f, "verification_command")
    return {
        "solution": _g(f, "recommendation") or _g(f, "remediation"),
        "steps": steps,
        "suggestedOwner": rm.suggested_owner(f),
        "validation": validation,
        "priorityRationale": _g(f, "observed_impact"),
        "references": _as_list(_g(f, "references")),
    }


def _finding_block(
    f: Any, *, tenant_id: str | None, tier: str, visibility: str, source_brand: str = _BRAND_SOURCE_NAME
) -> dict[str, Any]:
    is_full = visibility == VISIBILITY_FULL
    is_locked = visibility == VISIBILITY_LOCKED
    is_valhalla = tier == "valhalla"
    with_frameworks = tier in _TIERS_WITH_COMPLIANCE
    severity = str(_g(f, "severity", "info") or "info").lower()
    desc = None if is_locked else (_g(f, "description") or None)

    ragnarok = {
        "title": _g(f, "title") or "Untitled finding",
        "weaknessId": rm.weakness_id(tenant_id, f),
        "weaknessType": rm.weakness_type(f),
        "description": desc,
        "summary": None if is_locked else (desc[:200] if desc else None),
        "severity": severity,
        "status": "open",
        "category": rm.category_slug(f),
        "impact": _g(f, "observed_impact") if is_full else None,
        "recommendation": _g(f, "recommendation") if is_full else None,
        "confidence": _g(f, "confidence"),
        "riskScore": rm.risk_score(f),
        "isDuplicate": bool(_g(f, "dedup_status") == "duplicate"),
        "duplicateOf": None,
        "falsePositiveProbability": None,
    }

    # F0.4 / MISS-LOCKED-TARGET-02 / TIER-MID-05 — a LOCKED (Overview non-teaser)
    # finding exposes ONLY title/severity/weakness-id/risk-score (+ CWE/OWASP, D7).
    # The affected asset, detecting tool and tags are the paid writeup and are
    # emitted as an all-null target / empty tags / brand source name here too, so no
    # format leaks them even on the admin/raw path where projection did not clear them.
    if is_locked:
        target = dict(_NULL_TARGET)
        classification = {
            "owasp": _as_list(_g(f, "owasp_category")),
            "cwe": _as_list(_g(f, "cwe")),
            "wasc": [],
            "cve": [],
            "tags": [],
            "frameworkMappings": None,
            "impactTypes": [],
        }
        source_name = source_brand
    else:
        target = _target_block(f)
        classification = _classification_block(f, with_frameworks=with_frameworks)
        source_name = _g(f, "tool_name") or source_brand

    return {
        "id": _g(f, "finding_id") or rm.weakness_id(tenant_id, f),
        "ragnarok": ragnarok,
        "source": {
            "provider": "argus",
            "name": source_name,
            "type": "external-scan",
            "version": None if is_locked else _g(f, "tool_version"),
            "findingId": _g(f, "finding_id"),
        },
        "target": target,
        "classification": classification,
        # Proof / fix are PAID: only "full" findings expose them, and raw proof /
        # numbered steps are further gated to Valhalla (see block builders).
        "evidence": _evidence_block(f, raw_ok=is_valhalla) if is_full else None,
        "remediation": _remediation_block(f, steps_ok=is_valhalla) if is_full else None,
        "assessment": {
            "findingType": "external-security-observation",
            "complianceConclusion": "requires-review",
        }
        if with_frameworks
        else None,
        "timestamps": {
            "firstSeenAt": _g(f, "timestamp_utc"),
            "lastSeenAt": _g(f, "timestamp_utc"),
        },
        # raw is Valhalla-only.
        "raw": None,
        "metadata": {
            "schemaVersion": SCHEMA_VERSION,
            "normalizedBy": "argus",
            "synthetic": False,
            "labels": {"locked": is_locked},
        },
    }


# --------------------------------------------------------------------------- #
# Top-level builder
# --------------------------------------------------------------------------- #
def _dark_web_block(raw: dict[str, Any] | None, *, tier: str = "valhalla") -> dict[str, Any] | None:
    """Tier-aware dark-web block (DES-ES-14 / TIER-ASG-03).

    Only Full Surface (``valhalla``) renders a secret value, and even then masked.
    Continuous (``asgard``) and the Overview add-on keep the identity / source /
    date / severity but NEVER a secret value (masked or not) and never a
    ``secretKind`` of ``plaintext``: for a hashed exposure only ``hash`` survives.
    """
    if not raw or not isinstance(raw, dict):
        return None
    is_valhalla = (tier or "").strip().lower() == "valhalla"
    summary_src = raw.get("summary") if isinstance(raw.get("summary"), dict) else raw
    summary = {
        "accounts": _int_or_none(summary_src.get("accounts") or raw.get("total_tracked")),
        "sources": _int_or_none(summary_src.get("sources")),
        "plaintext": _int_or_none(summary_src.get("plaintext")),
        "hashed": _int_or_none(summary_src.get("hashed")),
    }
    exposures: list[dict[str, Any]] = []
    for row in _as_list(raw.get("exposures") or raw.get("rows")):
        if not isinstance(row, dict):
            continue
        kind = row.get("secretKind") or row.get("secret_kind")
        is_hash = str(kind or "").strip().lower() in ("hash", "hashed")
        if is_valhalla:
            secret = redact_secret(row.get("secret"), kind)
            algorithm = row.get("algorithm")
            secret_kind = kind
        else:
            # Continuous / Overview add-on: no secret value in any form; keep the
            # secret KIND only for hashes (never "plaintext").
            secret = None
            algorithm = None
            secret_kind = kind if is_hash else None
        exposures.append(
            {
                "id": row.get("id"),
                "identity": row.get("identity"),
                "identityKind": row.get("identityKind") or row.get("exposure_type"),
                "source": row.get("source") or row.get("source_ref"),
                "breachedAt": row.get("breachedAt") or row.get("breached_at"),
                "exposed": _as_list(row.get("exposed")),
                "secretKind": secret_kind,
                "algorithm": algorithm,
                "secret": secret,
                "severity": row.get("severity"),
                "notes": row.get("notes") or row.get("summary"),
            }
        )
    return {
        "monitored": bool(raw.get("monitored", True)),
        "query": raw.get("query") or raw.get("monitored_domain"),
        "exposuresFound": bool(exposures),
        "summary": summary,
        "exposures": exposures,
    }


def build_ragnarok_json(
    data: ReportData,
    *,
    tier: str,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the full ragnarok 2.1.0 export dict from projected ``data``."""
    ctx = dict(context or {})
    tier = (tier or "midgard").strip().lower()
    tenant_id = data.tenant_id
    # finding_visibility is None only for an UNPROJECTED ReportData (admin/raw path)
    # → treat as all-full. When the map EXISTS, a finding missing from it fails
    # CLOSED to locked (never leak paid detail for an unmapped finding).
    vmap = data.finding_visibility
    findings = list(data.findings or [])

    def _visibility_for(f: Any) -> str:
        if vmap is None:
            return VISIBILITY_FULL
        return vmap.get(_g(f, "finding_id", "") or "", VISIBILITY_LOCKED)

    sev = data.summary
    by_sev = {
        "critical": int(getattr(sev, "critical", 0) or 0),
        "high": int(getattr(sev, "high", 0) or 0),
        "medium": int(getattr(sev, "medium", 0) or 0),
        "low": int(getattr(sev, "low", 0) or 0),
        "info": int(getattr(sev, "info", 0) or 0),
    }
    domain = ctx.get("domain") or data.target or _NOT_ASSESSED
    # dark_web_monitoring is already tier-projected (None for free Midgard unless the
    # dark-web add-on was purchased); the block builder then applies per-tier secret
    # gating so no secret value / plaintext kind leaks below Full Surface.
    dark_web = _dark_web_block(data.dark_web_monitoring, tier=tier)

    brand_source = (ctx.get("brand") or {}).get("product") or _BRAND_SOURCE_NAME
    finding_objs = [
        _finding_block(
            f,
            tenant_id=tenant_id,
            tier=tier,
            visibility=_visibility_for(f),
            source_brand=brand_source,
        )
        for f in findings
    ]

    subdomains = None
    if tier in _TIERS_WITH_SUBDOMAINS and ctx.get("subdomains"):
        sd = ctx["subdomains"]
        subdomains = {
            "target": sd.get("target") or domain,
            "discovered": _int_or_none(sd.get("discovered")),
            "method": _as_list(sd.get("method")),
            "hosts": _as_list(sd.get("hosts")),
        }

    return {
        "agent": {
            "name": "ragnarok",
            "schemaVersion": SCHEMA_VERSION,
            "assessmentType": _ASSESSMENT_TYPE,
        },
        "report": {
            "title": "External Security Assessment",
            "assessmentName": ctx.get("assessmentName") or f"{domain} External Assessment",
            "client": {"name": ctx.get("clientName") or domain},
            "initiatedBy": ctx.get("initiatedBy"),
            "startedAt": ctx.get("startedAt") or data.created_at,
            "completedAt": ctx.get("completedAt") or data.created_at,
            "durationSeconds": _int_or_none(ctx.get("durationSeconds")),
            "scope": {
                "domain": domain,
                "hostsAssessed": _int_or_none(ctx.get("hostsAssessed")),
            },
        },
        "summary": {
            "total": len(findings),
            "open": len(findings),
            "bySeverity": by_sev,
            "subdomainsDiscovered": _int_or_none(ctx.get("subdomainsDiscovered")),
            "darkWebExposures": len(dark_web["exposures"]) if dark_web else 0,
            "assessmentBasis": ctx.get("assessmentBasis")
            or "Unauthenticated external security observations.",
            "note": ctx.get("note"),
        },
        "frameworks": rm.top_level_frameworks() if tier in _TIERS_WITH_COMPLIANCE else [],
        "findings": finding_objs,
        "subdomains": subdomains,
        "darkWeb": dark_web,
    }


def render_ragnarok_json_str(data: ReportData, *, tier: str, context: dict[str, Any] | None = None) -> str:
    # C-29 / F0.5 — strip any leaked internal storage key (``<tenant>/<scan>/…/<uuid>.json``)
    # to its basename, exactly as the legacy client-facing renderers do.
    return redact_internal_paths(
        json.dumps(build_ragnarok_json(data, tier=tier, context=context), indent=2, ensure_ascii=False)
    )


__all__ = ["build_ragnarok_json", "render_ragnarok_json_str", "load_schema", "redact_secret", "SCHEMA_VERSION"]
