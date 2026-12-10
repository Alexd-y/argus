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
import logging
import re
from pathlib import Path
from typing import Any

from src.findings.severity import SeverityBand, normalize_severity
from src.reports import ragnarok_mapping as rm
from src.reports.generators import ReportData
from src.reports.renderers._redact import redact_internal_paths
from src.reports.tier_classifier import VISIBILITY_FULL, VISIBILITY_LOCKED, VISIBILITY_SHORT

logger = logging.getLogger(__name__)

#: MAP-STAT-17 — the operational lifecycle states that map 1:1 to ragnarok.status.
_LIFECYCLE_STATUSES = frozenset({"open", "fixed", "accepted_risk", "false_positive"})


def _norm_severity(raw: Any) -> str:
    """Severity coerced to the schema enum (critical|high|medium|low|info).

    MAP-STAT-17 — normalise through :mod:`src.findings.severity` so a non-canonical
    label (``informational`` → ``info``; ``unknown`` / unmapped → ``info`` with a
    log) never fails the JSON Schema enum, is never counted in ``total`` while being
    dropped from every ``bySeverity`` bucket, and never produces an unstyled pill.
    """
    band = normalize_severity(raw)
    if band == SeverityBand.INFORMATIONAL:
        return "info"
    if band == SeverityBand.UNKNOWN:
        s = str(raw or "").strip()
        if s and s.lower() not in ("info", "informational"):
            logger.warning("ragnarok_severity_coerced_to_info", extra={"raw_severity": s})
        return "info"
    return band.value


def _status_from_lifecycle(f: Any) -> str:
    """ragnarok.status from the canonical lifecycle (MAP-STAT-17).

    ``lifecycle`` (open | fixed | accepted_risk | false_positive) wins; a bare
    ``false_positive`` flag is honoured next; otherwise the finding is ``open``.
    """
    lifecycle = str(_g(f, "lifecycle", "") or "").strip().lower()
    if lifecycle in _LIFECYCLE_STATUSES:
        return lifecycle
    if _g(f, "false_positive", False):
        return "false_positive"
    return "open"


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
# TLS & HTTP security-header analysis is a paid section (§0.1 row 11): Continuous +
# Full Surface only, never Overview.
_TIERS_WITH_TLS_HEADERS = frozenset({"asgard", "valhalla"})
# Internal-only intel keys that must never reach customer bytes: _provenance carries
# collector/tool names, and the subdomain list is rendered via the Attack Surface /
# Assets appendix sections (F3.3), not Target Intelligence.
_INTEL_INTERNAL_KEYS = frozenset({"_provenance", "subdomains"})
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


# VAL-DW-26 — a value the SOURCE already redacted (``de••••••!``, ``Ba••••••2019``)
# must survive verbatim so the Valhalla output matches the reference PDF byte-for-byte.
# Strict shape: up to 2 lead chars, a run of 4+ bullets, up to 4 trail chars. A raw
# secret that merely contains a stray bullet (needs 4 consecutive) will not match.
_ALREADY_MASKED_RE = re.compile(r"^.{0,2}•{4,}.{0,4}$")


def redact_secret(secret: str | None, kind: str | None = None) -> str | None:
    """Mask a leaked secret the same way the PDF does (never full plaintext).

    Idempotent (VAL-DW-26): a value already redacted/truncated by the source is
    returned unchanged — a masked plaintext (``Ba••••••2019``) or, for a hash kind,
    an ellipsis-truncated prefix of at most 16 visible chars (``$P$Bp.ZDNMM98…``).
    Otherwise a hash keeps a 16-char prefix then an ellipsis (``5baa61e4c9b9abcd…``)
    and anything else shows the first two chars, bullets, and the last two
    (``Sp••••••••23``).
    """
    if not secret:
        return secret
    s = str(secret)
    is_hash = (kind or "").strip().lower() in ("hash", "hashed")
    # Already-redacted by the source → keep the reference form exactly.
    if _ALREADY_MASKED_RE.match(s):
        return s
    if is_hash and s.endswith("…") and len(s[:-1]) <= 16:
        return s
    if is_hash:
        # A hash is a one-way digest, not the plaintext secret; the reference shows
        # a 16-char prefix. Only reveal a prefix for a clearly-hash-length value.
        return f"{s[:16]}…" if len(s) >= 16 else "••••••••"
    # Plaintext: fully mask anything short; for longer values show at most 2 lead +
    # 2 trail with a FIXED bullet run so the exact length is never disclosed
    # (matches the reference form ``Sp••••••••23``).
    if len(s) < 10:
        return "••••••••"
    return f"{s[:2]}{'•' * 8}{s[-2:]}"


# --------------------------------------------------------------------------- #
# Finding block builders
# --------------------------------------------------------------------------- #
def _target_block(f: Any, ctx: dict[str, Any]) -> dict[str, Any]:
    """Affected-asset block — derived by the mapping layer (F2.2 / VAL-TGT-25)."""
    return rm.finding_target(f, ctx)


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
        # Short impact LABELS from the CWE/category table — never the impact sentence.
        "impactTypes": rm.impact_types(f),
    }


def _evidence_block(f: Any, ctx: dict[str, Any], *, raw_ok: bool) -> dict[str, Any]:
    """Evidence block (F2.3). ``summary``/``matchedAt``/``assessmentMethod`` come from
    the PoC via the mapping layer (never the description or impact). The extracted
    record and the raw request/response are deep proof — Valhalla-only (``raw_ok``),
    and the raw HTTP is path-redacted."""
    ev = rm.finding_evidence(f, ctx, raw_ok=raw_ok)
    extracted = ev["extractedResults"] if raw_ok else []
    http = (
        [redact_internal_paths(str(b)) for b in (_g(f, "raw_request"), _g(f, "raw_response")) if b]
        if raw_ok
        else []
    )
    return {
        "summary": ev["summary"],
        "matcher": ev["matcher"],
        "matchedAt": ev["matchedAt"],
        "parameter": ev["parameter"],
        "extractedResults": extracted,
        "http": http,
        "assessmentMethod": ev["assessmentMethod"],
    }


def _remediation_block(f: Any, rem: dict[str, Any], *, steps_ok: bool) -> dict[str, Any]:
    """Remediation block (F2.1). Solution + validation + references come from the
    mapping/KB layer; numbered steps and a raw verification command are Valhalla-only
    (``steps_ok``). Asgard gets the solution paragraph + a safe validation line."""
    steps = list(rem["steps"]) if steps_ok else []
    validation = rem["validation"]
    if steps_ok and not validation:
        validation = _g(f, "verification_command")
    return {
        "solution": rem["solution"],
        "steps": steps,
        "suggestedOwner": rm.suggested_owner(f),
        "validation": validation,
        "priorityRationale": rm.priority_rationale(f),
        "references": list(rem["references"]),
    }


def _finding_block(
    f: Any,
    *,
    tenant_id: str | None,
    tier: str,
    visibility: str,
    ctx: dict[str, Any] | None = None,
    source_brand: str = _BRAND_SOURCE_NAME,
) -> dict[str, Any]:
    ctx = ctx or {}
    is_full = visibility == VISIBILITY_FULL
    is_locked = visibility == VISIBILITY_LOCKED
    is_valhalla = tier == "valhalla"
    with_frameworks = tier in _TIERS_WITH_COMPLIANCE
    severity = _norm_severity(_g(f, "severity", "info"))
    desc = None if is_locked else (_g(f, "description") or None)
    visibility_label = (
        VISIBILITY_FULL if is_full else (VISIBILITY_LOCKED if is_locked else VISIBILITY_SHORT)
    )

    # Remediation is computed once (full findings only) and reused for both the
    # ragnarok.recommendation field and the remediation block.
    rem = rm.finding_remediation(f, ctx) if is_full else None

    ragnarok = {
        "title": _g(f, "title") or "Untitled finding",
        "weaknessId": rm.weakness_id(tenant_id, f),
        "weaknessType": rm.weakness_type(f),
        "description": desc,
        "summary": None if is_locked else rm.short_summary(f),
        "severity": severity,
        "status": _status_from_lifecycle(f),
        "category": rm.category_slug(f),
        "impact": _g(f, "observed_impact") if is_full else None,
        "recommendation": (rem.get("solution") if rem else None) if is_full else None,
        "confidence": rm.display_confidence(f),
        "riskScore": rm.risk_score(f),
        "isDuplicate": bool(_g(f, "dedup_status") == "duplicate"),
        "duplicateOf": None,
        "falsePositiveProbability": None,
        # Owner is NOT paid detail (MAP-OWNER-10 / REAL-RR-11): emit it top-level for
        # EVERY visibility so the Fix Plan by Owner never shows an "Unassigned" row.
        "suggestedOwner": rm.suggested_owner(f),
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
        target = _target_block(f, ctx)
        classification = _classification_block(f, with_frameworks=with_frameworks)
        source_name = _g(f, "tool_name") or source_brand

    first_seen = _g(f, "first_seen_at") or _g(f, "timestamp_utc")
    last_seen = _g(f, "timestamp_utc") or first_seen
    block = {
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
        "evidence": _evidence_block(f, ctx, raw_ok=is_valhalla) if is_full else None,
        "remediation": (
            _remediation_block(f, rem, steps_ok=is_valhalla)
            if (is_full and rem is not None)
            else None
        ),
        "assessment": (
            {
                "findingType": "external-security-observation",
                "complianceConclusion": "requires-review",
            }
            if with_frameworks
            else None
        ),
        "timestamps": {
            "firstSeenAt": first_seen,
            "lastSeenAt": last_seen,
        },
        # raw is Valhalla-only.
        "raw": None,
        "metadata": {
            "schemaVersion": SCHEMA_VERSION,
            "normalizedBy": "argus",
            "synthetic": False,
            # F2.9 — add the three-state visibility label (full | short | locked).
            # ``locked`` keeps its existing meaning (true ONLY for a locked finding)
            # because the HTML/MD/CSV card renderers key the all-null / card-hidden
            # treatment off it; a SHORT (paid) finding keeps its own target.
            "labels": {"locked": is_locked, "visibility": visibility_label},
        },
    }

    # TIER-MID-03 — the single Overview (Midgard) teaser is written by
    # midgard_free.build_teaser_writeup so the one free sample is a complete,
    # non-exploit writeup (what / evidence / why / fix) built from the deterministic
    # safe-fix recipe, not raw Finding fields. The fix text falls back to the KB
    # solution (TIER-ALL-01) when the finding has no safe config recipe.
    if tier == "midgard" and is_full:
        from src.reports.midgard_free import build_teaser_writeup

        teaser = build_teaser_writeup(f)
        if teaser is not None:
            kb_solution = rem.get("solution") if rem else None
            fix = teaser.get("fix") or kb_solution
            block["ragnarok"]["description"] = (
                teaser.get("what") or block["ragnarok"]["description"]
            )
            block["ragnarok"]["impact"] = teaser.get("why") or block["ragnarok"]["impact"]
            block["ragnarok"]["recommendation"] = fix
            if block["evidence"] is not None:
                block["evidence"]["summary"] = (
                    teaser.get("evidence") or block["evidence"]["summary"]
                )
            if block["remediation"] is not None:
                block["remediation"]["solution"] = fix
    return block


# --------------------------------------------------------------------------- #
# Top-level builder
# --------------------------------------------------------------------------- #
#: DWM statuses that mean the target was NOT monitored → ``darkWeb = null`` so the KPI
#: shows "Not monitored" / "—" and the section is omitted, never a misleading "0"
#: (F3.5). ``ran_empty`` and ``present`` DO render — a 0 there is a real "monitored,
#: none found" tally.
_DARK_WEB_NULL_STATUSES = frozenset({"disabled", "not_entitled", "not_collected"})
_PLAINTEXT_SECRET_KINDS = frozenset({"plaintext", "cleartext", "password", "plain"})
_HASHED_SECRET_KINDS = frozenset({"hash", "hashed"})


def _normalise_dw_observation(o: dict[str, Any]) -> dict[str, Any]:
    """Map a production ``DarkWebReport.to_summary_dict().observations[]`` row to the
    common exposure row shape the block builder understands (F3.5).

    Production observations carry NO plaintext secret — only a report-safe
    ``redacted_summary`` and a selector hash — so ``secret`` stays absent and the
    identity comes from the masked identity the collector supplies (F3-E3), falling
    back to ``None`` (rendered as ``—``) rather than a raw selector hash."""
    return {
        "id": o.get("id"),
        "identity": o.get("masked_identity") or o.get("maskedIdentity"),
        "identityKind": o.get("selector_kind"),
        "source": o.get("source_network") or o.get("source_ref"),
        "breachedAt": o.get("observed_at"),
        "exposed": [o["exposure_type"]] if o.get("exposure_type") else [],
        "secretKind": o.get("secret_kind"),
        "algorithm": o.get("algorithm"),
        # No plaintext secret exists in the production contract.
        "secret": None,
        "severity": o.get("severity"),
        "notes": o.get("redacted_summary"),
    }


def _dark_web_block(raw: dict[str, Any] | None, *, tier: str = "valhalla") -> dict[str, Any] | None:
    """Tier-aware dark-web block (DES-ES-14 / TIER-ASG-03 / F3.5).

    Consumes BOTH the production shape (``status`` + ``observations`` +
    ``counts_by_*`` from ``DarkWebReport.to_summary_dict``) and the legacy ragnarok
    fixture shape (``summary`` + ``exposures``). A not-monitored status
    (disabled | not_entitled | not_collected) returns ``None`` so the section is
    omitted and the KPI reads "Not monitored", never a fabricated 0.

    Only Full Surface (``valhalla``) renders a secret value, and even then masked.
    Continuous (``asgard``) and the Overview add-on keep the identity / source /
    date / severity but NEVER a secret value (masked or not) and never a
    ``secretKind`` of ``plaintext``: for a hashed exposure only ``hash`` survives.
    """
    if not raw or not isinstance(raw, dict):
        return None
    status = str(raw.get("status") or "").strip().lower()
    if status in _DARK_WEB_NULL_STATUSES:
        return None
    is_valhalla = (tier or "").strip().lower() == "valhalla"

    production = isinstance(raw.get("observations"), list)
    raw_rows = (
        raw.get("observations") if production else _as_list(raw.get("exposures") or raw.get("rows"))
    )
    exposures: list[dict[str, Any]] = []
    counted_plaintext = 0
    counted_hashed = 0
    for row in raw_rows or []:
        if not isinstance(row, dict):
            continue
        if production:
            row = _normalise_dw_observation(row)
        kind = row.get("secretKind") or row.get("secret_kind")
        kind_l = str(kind or "").strip().lower()
        is_hash = kind_l in _HASHED_SECRET_KINDS
        if kind_l in _PLAINTEXT_SECRET_KINDS:
            counted_plaintext += 1
        elif is_hash:
            counted_hashed += 1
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

    summary_src = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    counts_by_source = raw.get("counts_by_source")
    accounts = _int_or_none(
        summary_src.get("accounts")
        if summary_src.get("accounts") is not None
        else (raw.get("observation_count") if production else raw.get("total_tracked"))
    )
    if accounts is None and production:
        accounts = len(exposures)
    sources = summary_src.get("sources")
    if sources is None and isinstance(counts_by_source, dict):
        sources = len(counts_by_source)
    plaintext = summary_src.get("plaintext")
    hashed = summary_src.get("hashed")
    if plaintext is None and hashed is None:
        # Derived from the per-row secret kinds (production never ships an explicit
        # plaintext/hashed split); unknown-kind rows are counted as neither.
        plaintext, hashed = counted_plaintext, counted_hashed
    summary = {
        "accounts": accounts,
        "sources": _int_or_none(sources),
        "plaintext": _int_or_none(plaintext),
        "hashed": _int_or_none(hashed),
    }
    return {
        "monitored": True,
        "status": status or "present",
        "query": raw.get("query") or raw.get("monitored_domain") or raw.get("target"),
        "exposuresFound": bool(exposures),
        "summary": summary,
        "exposures": exposures,
    }


def _public_argus(ctx: dict[str, Any], tier: str) -> dict[str, Any] | None:
    """Tier-safe Target-Intelligence payload surfaced into the document (F3.1).

    ``ctx['argus']`` is built by :func:`build_ragnarok_context._tier_payload` and is
    already tier-gated (``tls``/``headers`` only for Continuous + Full Surface). Here we
    (a) drop the internal intel keys (``_provenance`` tool names, the subdomain list)
    so no collector name reaches customer bytes, and (b) re-assert the TLS/header tier
    gate defensively. Returns ``None`` when nothing is granted/collected.
    """
    argus = ctx.get("argus")
    if not isinstance(argus, dict) or not argus:
        return None
    out: dict[str, Any] = {}
    intel = argus.get("intel")
    if isinstance(intel, dict) and intel:
        out["intel"] = {k: v for k, v in intel.items() if k not in _INTEL_INTERNAL_KEYS}
    if tier in _TIERS_WITH_TLS_HEADERS:
        if argus.get("tls"):
            out["tls"] = argus["tls"]
        if argus.get("headers"):
            out["headers"] = argus["headers"]
    return out or None


#: Severity order (highest → lowest) used to derive a host's maximum severity.
_ATTACK_SEV_ORDER = ("critical", "high", "medium", "low", "info")


def _attack_surface(
    finding_objs: list[dict[str, Any]],
    *,
    domain: str,
    subdomains: dict[str, Any] | None,
    tier: str,
) -> dict[str, Any]:
    """Attack Surface aggregation (§3.3), built from the per-finding target blocks.

    A host is counted only when a finding's target survived tier projection: a LOCKED
    Overview finding carries an all-null target, so it contributes NO host and the host
    grid never leaks an affected asset on the free tier. Full Surface additionally folds
    in the discovered subdomains (``doc['subdomains'].hosts``), which may add hosts that
    have no finding of their own (``source = "subdomain"``). ``apex`` is always the scope
    domain, so the section is meaningful at every tier.
    """
    hosts: dict[str, dict[str, Any]] = {}

    def _entry(host: str) -> dict[str, Any]:
        return hosts.setdefault(
            host,
            {
                "host": host,
                "ipAddress": None,
                "ports": [],
                "bySeverity": dict.fromkeys(_ATTACK_SEV_ORDER, 0),
                "findings": 0,
                "maxSeverity": None,
                "source": "finding",
            },
        )

    for fb in finding_objs:
        tgt = fb.get("target") or {}
        host = tgt.get("host") or tgt.get("hostname")
        if not host:
            continue
        e = _entry(str(host))
        sev = fb.get("ragnarok", {}).get("severity")
        if sev in e["bySeverity"]:
            e["bySeverity"][sev] += 1
        e["findings"] += 1
        if not e["ipAddress"] and tgt.get("ipAddress"):
            e["ipAddress"] = tgt.get("ipAddress")
        port = tgt.get("port")
        if port and str(port) not in e["ports"]:
            e["ports"].append(str(port))

    if tier in _TIERS_WITH_SUBDOMAINS and subdomains:
        for h in subdomains.get("hosts") or []:
            if not isinstance(h, dict):
                continue
            hn = h.get("hostname") or h.get("host")
            if not hn:
                continue
            e = _entry(str(hn))
            if e["findings"] == 0:
                e["source"] = "subdomain"
            if not e["ipAddress"] and h.get("ipAddress"):
                e["ipAddress"] = h.get("ipAddress")
            for p in _as_list(h.get("ports")):
                if str(p) and str(p) not in e["ports"]:
                    e["ports"].append(str(p))

    for e in hosts.values():
        e["maxSeverity"] = next((s for s in _ATTACK_SEV_ORDER if e["bySeverity"][s] > 0), None)

    def _sort_key(e: dict[str, Any]) -> tuple[int, int, str]:
        rank = (
            _ATTACK_SEV_ORDER.index(e["maxSeverity"])
            if e["maxSeverity"]
            else len(_ATTACK_SEV_ORDER)
        )
        return (rank, -e["findings"], e["host"])

    return {
        "apex": domain,
        "hosts": sorted(hosts.values(), key=_sort_key),
        "subdomainsDiscovered": _int_or_none(subdomains.get("discovered")) if subdomains else None,
    }


def _compliance(finding_objs: list[dict[str, Any]], *, tier: str) -> list[dict[str, Any]]:
    """Per-framework compliance control roll-up (§3.4) — Continuous + Full Surface only.

    For each top-level framework, aggregate the per-finding control mappings
    (``classification.frameworkMappings``) into Control · Name · Findings · Crit · High ·
    Med rows and the count of distinct findings that mapped to the framework. Replaces
    the OWASP roll-up table in customer documents. Returns ``[]`` below Continuous, so
    the section simply does not appear (tier gate)."""
    if tier not in _TIERS_WITH_COMPLIANCE:
        return []
    fw_meta = {fw["id"]: fw for fw in rm.top_level_frameworks()}
    controls: dict[str, dict[str, dict[str, Any]]] = {fid: {} for fid in fw_meta}
    mapped: dict[str, set[str]] = {fid: set() for fid in fw_meta}
    for fb in finding_objs:
        fm = (fb.get("classification") or {}).get("frameworkMappings") or {}
        if not isinstance(fm, dict):
            continue
        sev = fb.get("ragnarok", {}).get("severity")
        fid_finding = fb.get("id")
        for fw_id, ctrls in fm.items():
            if fw_id not in controls or not isinstance(ctrls, list):
                continue
            touched = False
            for c in ctrls:
                if not isinstance(c, dict) or not c.get("id"):
                    continue
                entry = controls[fw_id].setdefault(
                    str(c["id"]),
                    {
                        "id": str(c["id"]),
                        "name": c.get("name"),
                        "findings": 0,
                        "critical": 0,
                        "high": 0,
                        "medium": 0,
                    },
                )
                entry["findings"] += 1
                if sev in ("critical", "high", "medium"):
                    entry[sev] += 1
                touched = True
            if touched and fid_finding:
                mapped[fw_id].add(str(fid_finding))
    out: list[dict[str, Any]] = []
    for fw_id, meta in fw_meta.items():
        rows = sorted(controls[fw_id].values(), key=lambda c: (-c["findings"], c["id"]))
        out.append(
            {
                "id": fw_id,
                "name": meta.get("name"),
                "mappingBasis": meta.get("mappingBasis"),
                "mappedFindings": len(mapped[fw_id]),
                "controls": rows,
            }
        )
    return out


#: Roadmap + hardening review are a Full-Surface (Valhalla) deliverable only (F3.6).
_TIERS_WITH_ROADMAP = frozenset({"valhalla"})
_TIERS_WITH_HARDENING = frozenset({"valhalla"})


def _risk_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _roadmap(finding_objs: list[dict[str, Any]], *, tier: str) -> dict[str, Any] | None:
    """Deterministic remediation roadmap (§F3.6, Full Surface only).

    Three fixed buckets, assigned once per finding (no LLM): ``Now`` = critical OR
    riskScore ≥ 9.0; ``Within 30 days`` = remaining high, plus medium with riskScore
    ≥ 5.0; ``Within 90 days`` = everything else. Each bucket carries its count, the
    distinct suggested owners, and ``{weaknessId}: {title}`` items. Empty buckets are
    dropped; returns ``None`` below Full Surface or when there is nothing to plan.
    """
    if tier not in _TIERS_WITH_ROADMAP:
        return None
    now: list[dict[str, Any]] = []
    soon: list[dict[str, Any]] = []
    later: list[dict[str, Any]] = []
    for fb in finding_objs:
        rr = fb.get("ragnarok", {}) or {}
        sev = rr.get("severity")
        score = rr.get("riskScore")
        s = _risk_float(score)
        item = {
            "weaknessId": rr.get("weaknessId"),
            "title": rr.get("title"),
            "owner": rr.get("suggestedOwner"),
            "severity": sev,
            "riskScore": score,
        }
        if sev == "critical" or s >= 9.0:
            now.append(item)
        elif sev == "high" or (sev == "medium" and s >= 5.0):
            soon.append(item)
        else:
            later.append(item)
    buckets: list[dict[str, Any]] = []
    for key, label, items in (
        ("now", "Now", now),
        ("30d", "Within 30 days", soon),
        ("90d", "Within 90 days", later),
    ):
        if not items:
            continue
        owners = sorted({i["owner"] for i in items if i.get("owner")})
        buckets.append(
            {"key": key, "label": label, "count": len(items), "owners": owners, "items": items}
        )
    return {"buckets": buckets} if buckets else None


#: Keyword signals (lower-cased title/category match) for the two derived hardening rows.
_VERSION_DISCLOSURE_SIGNALS = (
    "version disclosure",
    "banner",
    "x-powered-by",
    "server header",
    "software version",
    "version information",
)
_OUTDATED_COMPONENT_SIGNALS = (
    "outdated",
    "end-of-life",
    "end of life",
    "obsolete",
    "known vulnerabilities",
    "vulnerable component",
    "unsupported version",
)


def _finding_matches(finding_objs: list[dict[str, Any]], signals: tuple[str, ...]) -> list[str]:
    """Titles of findings whose title OR category matches any signal (lower-cased)."""
    hits: list[str] = []
    for fb in finding_objs:
        rr = fb.get("ragnarok", {}) or {}
        hay = f"{rr.get('title') or ''} {rr.get('category') or ''}".lower()
        if any(sig in hay for sig in signals):
            title = rr.get("title")
            if title:
                hits.append(str(title))
    return hits


def _header_present(row: dict[str, Any]) -> bool:
    """Tri-state header presence: a bool ``present`` or a ``status`` of 'present'.

    ``build_header_analysis`` rows carry a bool ``present``; VH-008 security-header
    rows carry a ``status`` of ``'present'`` / ``'missing'`` with no ``present`` key
    (the same tri-state the asgard observed-headers reader handles)."""
    present = row.get("present")
    if present is None:
        present = row.get("status")
    return present in (True, "true", "yes", "present")


def _tls_rows_status(tls: Any) -> str:
    """Aggregate a single pass/weak/fail/Not-assessed status from the TLS analysis rows."""
    rows = (tls or {}).get("rows") if isinstance(tls, dict) else None
    if not rows:
        return _NOT_ASSESSED
    statuses = [str(r.get("status") or "").strip().lower() for r in rows if isinstance(r, dict)]
    if "fail" in statuses:
        return "fail"
    if "weak" in statuses:
        return "weak"
    if "pass" in statuses:
        return "pass"
    return _NOT_ASSESSED


def _tls_protocols_text(tls: Any) -> str | None:
    """The negotiated-protocols result string from the TLS analysis, if present."""
    rows = (tls or {}).get("rows") if isinstance(tls, dict) else None
    for r in rows or []:
        if isinstance(r, dict) and "protocol" in str(r.get("check") or "").lower():
            res = r.get("result")
            if res:
                return str(res)
    return None


def _parse_port_numbers(ports: Any) -> list[int]:
    """Extract distinct integer port numbers from the intel ``ports`` list."""
    out: list[int] = []
    for p in _as_list(ports):
        raw = p.get("port") if isinstance(p, dict) else p
        m = re.search(r"\d+", str(raw or ""))
        if m:
            n = int(m.group())
            if n not in out:
                out.append(n)
    return sorted(out)


def _detect_platform(intel: dict[str, Any]) -> str | None:
    """Detect a hosting platform we have platform-specific hardening advice for."""
    techs = intel.get("technologies") if isinstance(intel, dict) else None
    hay = " ".join(str(t) for t in _as_list(techs)).lower()
    if "vercel" in hay:
        return "vercel"
    return None


_STANDARD_WEB_PORTS = frozenset({80, 443})


def _hardening(
    finding_objs: list[dict[str, Any]],
    argus: dict[str, Any] | None,
    *,
    domain: str,
    tier: str,
) -> dict[str, Any] | None:
    """Server-configuration / hardening review (§F3.6, Full Surface only).

    A fixed checklist of five areas — transport security, HTTP headers, service
    exposure, version disclosure, outdated components — each a row of Area ·
    Observation · Status (pass/weak/fail/Not assessed) · Recommended setting · How to
    verify. Every value is derived from collected data (``doc['argus']`` + findings);
    a source that did not run yields an honest ``Not assessed`` row, never invented
    data. Platform-specific advice is emitted only for a detected platform (Vercel →
    ``vercel.json``), stack-neutral otherwise. Returns ``None`` below Full Surface or
    when nothing at all was assessed (every row Not assessed).
    """
    if tier not in _TIERS_WITH_HARDENING:
        return None
    argus = argus or {}
    intel = argus.get("intel") if isinstance(argus.get("intel"), dict) else {}
    platform = _detect_platform(intel)
    host = domain or "the target"
    rows: list[dict[str, Any]] = []

    # 1. Transport security (TLS) ------------------------------------------------
    tls = argus.get("tls")
    tls_status = _tls_rows_status(tls)
    rows.append(
        {
            "area": "Transport security (TLS)",
            "observation": _tls_protocols_text(tls) or _NOT_ASSESSED,
            "status": tls_status,
            "recommended": (
                "Serve TLS 1.2+ only; disable SSLv3/TLS 1.0/1.1 and weak ciphers; enable HSTS."
            ),
            "verify": f"Re-test the TLS endpoint of {host} for enabled protocols and ciphers.",
        }
    )

    # 2. HTTP security headers ---------------------------------------------------
    headers = argus.get("headers")
    hrows = headers.get("rows") if isinstance(headers, dict) else None
    if hrows:
        total = len(hrows)
        missing = [
            str(r.get("header")) for r in hrows if isinstance(r, dict) and not _header_present(r)
        ]
        present = total - len(missing)
        if not missing:
            h_status = "pass"
        elif present > 0:
            h_status = "weak"
        else:
            h_status = "fail"
        obs = f"{present} of {total} recommended security headers set"
        if missing:
            obs += f" (missing: {', '.join(missing)})"
        if platform == "vercel":
            rec = "Set the missing response headers in vercel.json `headers` (or your framework config)."
        else:
            rec = "Set the missing response headers at the edge/application."
        rows.append(
            {
                "area": "HTTP security headers",
                "observation": obs,
                "status": h_status,
                "recommended": rec,
                "verify": f"Inspect the response headers returned for https://{host}.",
            }
        )
    else:
        rows.append(
            {
                "area": "HTTP security headers",
                "observation": _NOT_ASSESSED,
                "status": _NOT_ASSESSED,
                "recommended": "Set Content-Security-Policy, HSTS, X-Content-Type-Options, "
                "Referrer-Policy and a frame-ancestors control.",
                "verify": f"Inspect the response headers returned for https://{host}.",
            }
        )

    # 3. Service exposure (ports) ------------------------------------------------
    port_nums = _parse_port_numbers(intel.get("ports"))
    if port_nums:
        extra = [p for p in port_nums if p not in _STANDARD_WEB_PORTS]
        p_status = "pass" if not extra else "weak"
        obs = ", ".join(str(p) for p in port_nums)
        if extra:
            obs += f" (non-web services exposed: {', '.join(str(p) for p in extra)})"
        rows.append(
            {
                "area": "Service exposure",
                "observation": obs,
                "status": p_status,
                "recommended": "Expose only the services required externally; firewall "
                "management and database ports.",
                "verify": f"Scan the full TCP port range of {host}; confirm only required "
                "services respond.",
            }
        )
    else:
        rows.append(
            {
                "area": "Service exposure",
                "observation": _NOT_ASSESSED,
                "status": _NOT_ASSESSED,
                "recommended": "Expose only the services required externally; firewall "
                "management and database ports.",
                "verify": f"Scan the full TCP port range of {host}; confirm only required "
                "services respond.",
            }
        )

    # 4. Version / banner disclosure --------------------------------------------
    version_hits = _finding_matches(finding_objs, _VERSION_DISCLOSURE_SIGNALS)
    if version_hits:
        rows.append(
            {
                "area": "Version disclosure",
                "observation": "; ".join(version_hits[:5]),
                "status": "weak",
                "recommended": "Suppress version/banner tokens (Server, X-Powered-By) at the edge.",
                "verify": f"Inspect the Server and X-Powered-By response headers of https://{host}.",
            }
        )
    elif hrows:
        # Headers were collected and carried no version banner finding.
        rows.append(
            {
                "area": "Version disclosure",
                "observation": "No version/banner token observed in the response headers.",
                "status": "pass",
                "recommended": "Keep version/banner tokens suppressed (Server, X-Powered-By).",
                "verify": f"Inspect the Server and X-Powered-By response headers of https://{host}.",
            }
        )
    else:
        rows.append(
            {
                "area": "Version disclosure",
                "observation": _NOT_ASSESSED,
                "status": _NOT_ASSESSED,
                "recommended": "Suppress version/banner tokens (Server, X-Powered-By) at the edge.",
                "verify": f"Inspect the Server and X-Powered-By response headers of https://{host}.",
            }
        )

    # 5. Outdated components -----------------------------------------------------
    outdated_hits = _finding_matches(finding_objs, _OUTDATED_COMPONENT_SIGNALS)
    if outdated_hits:
        rows.append(
            {
                "area": "Outdated components",
                "observation": "; ".join(outdated_hits[:5]),
                "status": "fail",
                "recommended": "Upgrade the flagged components to a supported, patched version.",
                "verify": "Compare detected component versions against vendor security advisories.",
            }
        )
    else:
        rows.append(
            {
                "area": "Outdated components",
                "observation": _NOT_ASSESSED,
                "status": _NOT_ASSESSED,
                "recommended": "Upgrade any out-of-support components to a maintained version.",
                "verify": "Compare detected component versions against vendor security advisories.",
            }
        )

    if all(r["status"] == _NOT_ASSESSED for r in rows):
        return None
    return {"rows": rows, "platform": platform}


# F3.9 — Upgrade block. Static, deterministic bullets mirroring the customer tier
# matrix in ``Frontend/src/lib/scan-tiers.ts`` (the differentiators the NEXT tier
# adds). Overview → Continuous names the rescan cadence (4 scans per month). No block
# on Full Surface (the top tier) or an unknown tier — the section is gated by presence.
_UPSELL: dict[str, dict[str, Any]] = {
    "midgard": {
        "nextTier": "Continuous",
        "title": "Upgrade to Continuous",
        "ctaText": "Upgrade to Continuous",
        "bullets": [
            "What to fix for every critical and important finding, with evidence",
            "SSL/TLS and HTTP security-header analysis",
            "Dark-web monitoring for leaked credentials on this target",
            "Continuous coverage — this target rescanned 4 times a month",
        ],
    },
    "asgard": {
        "nextTier": "Full Surface",
        "title": "Upgrade to Full Surface",
        "ctaText": "Upgrade to Full Surface",
        "bullets": [
            "Subdomain discovery and testing across your external surface",
            "Every finding unlocked, down to low severity",
            "Step-by-step remediation for each issue",
            "A prioritized fix roadmap and a server-hardening review",
        ],
    },
}


def _upsell(tier: str) -> dict[str, Any] | None:
    """F3.9 — the upgrade block for *tier* (``None`` on Full Surface / unknown)."""
    block = _UPSELL.get(tier)
    return {**block, "bullets": list(block["bullets"])} if block else None


# F3.10 — Methodology & Disclaimer appendix (every tier). Static prose + a tier-scoped
# list of technique labels mapped from the tooling each tier runs to neutral, human
# descriptions (never an internal tool name), a caveat, client/date disclaimer bullets
# and the end mark ``{company} · Schema {version} · {scanId}``.
_METHODOLOGY_PARAGRAPH = (
    "This assessment was performed as an automated external black-box security scan of "
    "the in-scope target from the public internet, without credentials or insider "
    "knowledge. The techniques below were applied across the granted scope, and every "
    "automated finding was reviewed before it was included in this report."
)
_METHODOLOGY_CAVEAT = (
    "A point-in-time external assessment cannot prove the absence of vulnerabilities: it "
    "reflects what was observable from outside the target during the scan window. Each "
    "finding should be validated in your environment before and after remediation."
)
_METHODOLOGY_TECHNIQUES_BASE = (
    "Passive reconnaissance and open-source intelligence",
    "DNS configuration and email-authentication review (SPF, DKIM, DMARC, DNSSEC)",
    "Web platform and technology fingerprinting",
    "Automated vulnerability scanning of the in-scope surface",
    "Manual verification of automated findings",
)
_METHODOLOGY_TECHNIQUES_TLS_HEADERS = (
    "TLS/SSL configuration and certificate analysis",
    "HTTP security-header inspection",
)
_METHODOLOGY_TECHNIQUES_SUBDOMAINS = (
    "Subdomain discovery and enumeration",
    "Per-host service and port exposure review",
)


def _methodology(data: ReportData, ctx: dict[str, Any], tier: str, domain: str) -> dict[str, Any]:
    """F3.10 — the Methodology & Disclaimer appendix payload (present in every tier)."""
    techniques = list(_METHODOLOGY_TECHNIQUES_BASE)
    if tier in _TIERS_WITH_TLS_HEADERS:
        techniques.extend(_METHODOLOGY_TECHNIQUES_TLS_HEADERS)
    if tier in _TIERS_WITH_SUBDOMAINS:
        techniques.extend(_METHODOLOGY_TECHNIQUES_SUBDOMAINS)

    client = ctx.get("clientName") or domain
    started = ctx.get("startedAt") or data.created_at
    completed = ctx.get("completedAt") or data.created_at
    window = (
        f"The assessment covers the scan window from {started} to {completed}."
        if started and completed
        else "The assessment reflects a single point-in-time scan window."
    )
    disclaimer = [
        f"This report was prepared for {client} and is confidential.",
        window,
        "Results reflect the target's externally observable state at scan time and may "
        "change as the environment changes.",
        "This report grants no authorization to test systems you do not own or operate.",
    ]
    company = (ctx.get("brand") or {}).get("company") or _BRAND_SOURCE_NAME
    scan_id = str(ctx.get("scanId") or ctx.get("scan_id") or data.scan_id or "").strip()
    end_mark = f"{company} · Schema {SCHEMA_VERSION}"
    if scan_id:
        end_mark += f" · {scan_id}"
    return {
        "paragraph": _METHODOLOGY_PARAGRAPH,
        "techniques": techniques,
        "caveat": _METHODOLOGY_CAVEAT,
        "disclaimer": disclaimer,
        "schemaVersion": SCHEMA_VERSION,
        "scanId": scan_id or None,
        "company": company,
        "endMark": end_mark,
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
            ctx=ctx,
            source_brand=brand_source,
        )
        for f in findings
    ]

    # MAP-STAT-17 — bySeverity and open are computed from the same normalised,
    # per-finding list the documents render, so sum(bySeverity) == total in every
    # file and ``open`` reflects the lifecycle (not a hardcoded len(findings)).
    by_sev = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
    open_count = 0
    for fb in finding_objs:
        rr = fb["ragnarok"]
        sv = rr["severity"] if rr["severity"] in by_sev else "info"
        by_sev[sv] += 1
        if rr["status"] == "open":
            open_count += 1

    subdomains = None
    if tier in _TIERS_WITH_SUBDOMAINS and ctx.get("subdomains"):
        sd = ctx["subdomains"]
        subdomains = {
            "target": sd.get("target") or domain,
            "discovered": _int_or_none(sd.get("discovered")),
            "method": _as_list(sd.get("method")),
            "hosts": _as_list(sd.get("hosts")),
        }

    # Computed once: the public Target-Intelligence payload feeds BOTH the ``argus``
    # extension key and the F3.6 hardening review (TLS posture + headers + ports).
    argus_public = _public_argus(ctx, tier)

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
            "total": len(finding_objs),
            "open": open_count,
            "bySeverity": by_sev,
            # F3.8 — subdomain discovery is a Full-Surface deliverable; gate it to the
            # tier-projected ``subdomains`` block so it never leaks into an Overview /
            # Continuous summary (the "Subdomains Discovered (0)" defect).
            "subdomainsDiscovered": subdomains.get("discovered") if subdomains else None,
            "darkWebExposures": len(dark_web["exposures"]) if dark_web else 0,
            "assessmentBasis": ctx.get("assessmentBasis")
            or "Unauthenticated external security observations.",
            "note": ctx.get("note"),
        },
        "frameworks": rm.top_level_frameworks() if tier in _TIERS_WITH_COMPLIANCE else [],
        # F3.4 — per-framework control roll-up (Continuous/Full Surface); drives the
        # Compliance Relevance control tables, replacing the OWASP roll-up.
        "compliance": _compliance(finding_objs, tier=tier),
        "findings": finding_objs,
        # F3.3 — Attack Surface aggregation (apex + per-host severity roll-up) derived
        # from the tier-projected finding targets; Full Surface folds in subdomains.
        "attackSurface": _attack_surface(
            finding_objs, domain=domain, subdomains=subdomains, tier=tier
        ),
        "subdomains": subdomains,
        "darkWeb": dark_web,
        # F3.1 — single documented extension key carrying the tier-gated Target
        # Intelligence payload (WHOIS/DNS/mail-auth/web-stack for all tiers; TLS +
        # HTTP headers for Continuous/Full Surface). Rendered by the section registry.
        "argus": argus_public,
        # F3.6 — Full-Surface-only deliverables: a deterministic remediation roadmap
        # (Now / 30d / 90d buckets) and a server-configuration hardening review. Both
        # are None below Full Surface, which tier-gates their sections by presence.
        "roadmap": _roadmap(finding_objs, tier=tier),
        "hardening": _hardening(finding_objs, argus_public, domain=domain, tier=tier),
        # F3.7 / F3.9 — customer-facing pricing/upgrade URL for the upsell CTAs
        # (short-findings group panels, upgrade blocks). None when not configured.
        "pricingUrl": ctx.get("pricingUrl"),
        # F3.9 — the upgrade block (Overview → Continuous, Continuous → Full Surface;
        # None on Full Surface). Static bullets mirror the customer tier matrix; the
        # section is gated by presence and its CTA links to ``pricingUrl``.
        "upsell": _upsell(tier),
        # F3.10 — Methodology & Disclaimer appendix (every tier): tier-scoped technique
        # labels, a caveat, client/date disclaimer bullets and the end mark.
        "methodology": _methodology(data, ctx, tier, domain),
    }


def render_ragnarok_json_str(
    data: ReportData, *, tier: str, context: dict[str, Any] | None = None
) -> str:
    # C-29 / F0.5 — strip any leaked internal storage key (``<tenant>/<scan>/…/<uuid>.json``)
    # to its basename, exactly as the legacy client-facing renderers do.
    return redact_internal_paths(
        json.dumps(
            build_ragnarok_json(data, tier=tier, context=context), indent=2, ensure_ascii=False
        )
    )


__all__ = [
    "build_ragnarok_json",
    "render_ragnarok_json_str",
    "load_schema",
    "redact_secret",
    "SCHEMA_VERSION",
]
