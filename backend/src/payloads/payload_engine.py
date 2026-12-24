"""§8.1 on-the-fly payload generation engine (plan 2026-12-22).

The signed catalog stays the deterministic knowledge base for exploitation
payloads. This engine ADDS LLM-generated batches (base + bypass variants) when
the catalog leaves slots empty or does not map a finding at all. Gated by
``argus_payload_engine_enabled`` (default off), routed local-first (WRB-33B,
cloud fallback per ``ARGUS_EXPLOIT_LLM``), and every result is cached in
``payload_generation_cache`` for audit + reuse.

Design contract (§8.1):
  - catalog Ed25519 signatures do NOT gate these batches — the catalog is a
    knowledge base, not an execution whitelist (§1.5/§17); the DB audit row IS
    the generation record (plan wording: «HMAC-проверка не блокирует»);
  - every failure degrades softly to ``[]`` — the executor keeps its
    catalog/PoC payloads and a scan never aborts on engine errors;
  - batches are bounded (count + per-payload length) and deduplicated.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr
from sqlalchemy import select

from src.db.models import PayloadGenerationCache
from src.db.session import async_session_factory, set_session_tenant
from src.llm.task_router import LLMTask

logger = logging.getLogger(__name__)

_MAX_PAYLOAD_LEN = 2048
_DEFAULT_MAX_PAYLOADS = 8
_HARD_MAX_PAYLOADS = 16

_SYSTEM_PROMPT = (
    "You are an expert penetration tester generating HTTP exploit payloads.\n"
    "Respond with ONLY a valid JSON object — no markdown, no prose.\n"
    'Format: {"payloads": [{"payload": "<string>", "kind": "base|bypass", '
    '"rationale": "<short>"}]}\n'
    "Rules:\n"
    "- Target the given vulnerability class, parameter and target context exactly.\n"
    "- Include a direct 'base' payload plus 'bypass' variants that evade common "
    "WAFs/filters (encoding, case, comments, whitespace) when context suggests filtering.\n"
    "- Keep every payload on a single line and free of newline characters.\n"
    "- Prefer safe, read-only or low-impact probes; never destructive "
    "(no DROP/DELETE/shutdown payloads).\n"
    "- Reuse placeholders ({param}, {canary}, {oast_host}) only when the target "
    "context explicitly mentions them."
)

_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "payloads": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "payload": {"type": "string"},
                    "kind": {"type": "string", "enum": ["base", "bypass"]},
                    "rationale": {"type": "string"},
                },
                "required": ["payload"],
            },
        }
    },
    "required": ["payloads"],
}


class GeneratedPayload(BaseModel):
    """One LLM-generated payload candidate (§8.1)."""

    payload: StrictStr = Field(min_length=1, max_length=_MAX_PAYLOAD_LEN)
    kind: Literal["base", "bypass"] = "base"
    rationale: StrictStr = Field(default="", max_length=512)


class PayloadEngineRequest(BaseModel):
    """Input contract for :func:`generate_payload_batch` (§8.1).

    ``target_context`` carries the free-form target knowledge the plan lists
    (stack, WAF fingerprint, HTTP responses, versions); ``attempt_history``
    carries previous payload outcomes so a re-generation can avoid repeats.
    """

    model_config = ConfigDict(extra="forbid")

    vuln_class: StrictStr = Field(min_length=1, max_length=64)
    cwe_ids: list[StrictInt] = Field(default_factory=list)
    scan_id: StrictStr | None = None
    tenant_id: StrictStr | None = None
    target_context: dict[StrictStr, Any] = Field(default_factory=dict)
    attempt_history: list[dict[str, Any]] = Field(default_factory=list)
    max_payloads: StrictInt = Field(default=_DEFAULT_MAX_PAYLOADS, ge=1, le=_HARD_MAX_PAYLOADS)


def engine_enabled() -> bool:
    """Runtime gate for the engine (``ARGUS_PAYLOAD_ENGINE_ENABLED``, default off)."""
    from src.core.config import settings

    return bool(getattr(settings, "argus_payload_engine_enabled", False))


def compute_context_hash(req: PayloadEngineRequest) -> str:
    """Stable SHA-256 over the generation inputs (CWE order-insensitive)."""
    blob = json.dumps(
        {
            "vuln_class": req.vuln_class,
            "cwe_ids": sorted(set(req.cwe_ids)),
            "target_context": req.target_context,
            "attempt_history": req.attempt_history,
        },
        sort_keys=True,
        default=str,
        separators=(",", ":"),
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _is_uuid(value: str | None) -> bool:
    if not value:
        return False
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError):
        return False
    return True


def _llm_mode_hint() -> str:
    """Recorded provenance: the ``ARGUS_EXPLOIT_LLM`` routing mode in effect."""
    mode = (os.environ.get("ARGUS_EXPLOIT_LLM") or "auto").strip().lower()
    return mode[:16] or "auto"


def _extract_json_object(text: str) -> Any | None:
    """Parse the LLM reply as JSON, tolerating fences/prefix prose (graceful)."""
    stripped = (text or "").strip()
    if not stripped:
        return None
    try:
        return json.loads(stripped)
    except (ValueError, TypeError):
        pass
    start = stripped.find("{")
    end = stripped.rfind("}")
    if 0 <= start < end:
        try:
            return json.loads(stripped[start : end + 1])
        except (ValueError, TypeError):
            return None
    return None


def _parse_batch(text: str, max_payloads: int) -> list[GeneratedPayload]:
    """Validate/dedupe/cap a parsed LLM reply into :class:`GeneratedPayload`s."""
    raw = _extract_json_object(text)
    if isinstance(raw, dict):
        items = raw.get("payloads")
    elif isinstance(raw, list):
        items = raw
    else:
        items = []
    out: list[GeneratedPayload] = []
    seen: set[str] = set()
    for item in items if isinstance(items, list) else []:
        if isinstance(item, str):
            payload, kind, rationale = item, "base", ""
        elif isinstance(item, dict):
            payload = str(item.get("payload") or "").strip()
            kind = item.get("kind") or "base"
            rationale = str(item.get("rationale") or "")[:512]
        else:
            continue
        if not payload or len(payload) > _MAX_PAYLOAD_LEN:
            continue
        if kind not in ("base", "bypass"):
            kind = "base"
        if payload in seen:
            continue
        seen.add(payload)
        out.append(
            GeneratedPayload(payload=payload, kind=kind, rationale=rationale)  # type: ignore[arg-type]
        )
        if len(out) >= max_payloads:
            break
    return out


async def _cache_lookup(tenant_id: str, ctx_hash: str) -> list[GeneratedPayload] | None:
    """Return a stored batch for ``(tenant_id, ctx_hash)`` or ``None`` on miss."""
    try:
        async with async_session_factory() as session:
            await set_session_tenant(session, tenant_id)
            res = await session.execute(
                select(PayloadGenerationCache.payloads)
                .where(
                    PayloadGenerationCache.tenant_id == tenant_id,
                    PayloadGenerationCache.context_hash == ctx_hash,
                )
                .limit(1)
            )
            row = res.first()
    except Exception as exc:  # noqa: BLE001 — cache misses must never abort
        logger.warning(
            "payload_engine_cache_lookup_failed",
            extra={"event": "payload_engine_cache_lookup_failed", "error": str(exc)},
        )
        return None
    if row is None:
        return None
    stored = row[0] if isinstance(row, tuple) else row
    out: list[GeneratedPayload] = []
    for item in stored if isinstance(stored, list) else []:
        try:
            out.append(GeneratedPayload.model_validate(item))
        except Exception:  # noqa: BLE001 — skip malformed stored entries
            continue
    return out or None


async def _cache_store(
    req: PayloadEngineRequest, tenant_id: str, ctx_hash: str, batch: list[GeneratedPayload]
) -> None:
    """Write the audit + reuse row (§8.1 «результат кэшируется в DB (аудит)»)."""
    try:
        async with async_session_factory() as session:
            await set_session_tenant(session, tenant_id)
            session.add(
                PayloadGenerationCache(
                    tenant_id=tenant_id,
                    scan_id=req.scan_id if _is_uuid(req.scan_id) else None,
                    vuln_class=req.vuln_class,
                    context_hash=ctx_hash,
                    payloads=[p.model_dump() for p in batch],
                    llm_mode=_llm_mode_hint(),
                    task_type=LLMTask.EXPLOIT_GENERATION.value,
                )
            )
            await session.commit()
    except Exception as exc:  # noqa: BLE001 — audit write must never abort
        logger.warning(
            "payload_engine_cache_store_failed",
            extra={"event": "payload_engine_cache_store_failed", "error": str(exc)},
        )


async def generate_payload_batch(
    req: PayloadEngineRequest,
) -> list[GeneratedPayload]:
    """Generate one bounded payload batch for ``req`` — soft-degrading.

    Order: gate → cache → LLM (local-first via ``call_llm_unified`` with
    ``local_first=True``, cloud fallback per ``ARGUS_EXPLOIT_LLM``) → parse →
    cache-store. Any failure returns ``[]`` so the executor keeps its
    catalog/PoC payloads.
    """
    if not engine_enabled():
        return []
    ctx_hash = compute_context_hash(req)
    tenant = req.tenant_id if _is_uuid(req.tenant_id) else None
    if tenant is not None:
        cached = await _cache_lookup(tenant, ctx_hash)
        if cached is not None:
            return cached
    try:
        from src.llm.facade import call_llm_unified

        text = await call_llm_unified(
            _SYSTEM_PROMPT,
            _build_user_prompt(req),
            task=LLMTask.EXPLOIT_GENERATION,
            scan_id=req.scan_id,
            phase="exploitation",
            local_first=True,
            response_schema=_RESPONSE_SCHEMA,
            temperature=0.2,
        )
    except Exception as exc:  # noqa: BLE001 — engine failure degrades softly
        logger.warning(
            "payload_engine_llm_failed",
            extra={
                "event": "payload_engine_llm_failed",
                "scan_id": req.scan_id or "",
                "vuln_class": req.vuln_class,
                "error": str(exc),
            },
        )
        return []
    batch = _parse_batch(text or "", req.max_payloads)
    if not batch:
        logger.info(
            "payload_engine_empty_batch",
            extra={"event": "payload_engine_empty_batch", "vuln_class": req.vuln_class},
        )
        return []
    if tenant is not None:
        await _cache_store(req, tenant, ctx_hash, batch)
    logger.info(
        "payload_engine_batch_generated",
        extra={
            "event": "payload_engine_batch_generated",
            "scan_id": req.scan_id or "",
            "vuln_class": req.vuln_class,
            "count": len(batch),
            "context_hash": ctx_hash[:12],
        },
    )
    return batch


def _build_user_prompt(req: PayloadEngineRequest) -> str:
    ctx = json.dumps(req.target_context, sort_keys=True, default=str)[:1500]
    attempts = json.dumps(req.attempt_history[-5:], default=str)[:1000]
    return (
        f"Vulnerability class: {req.vuln_class}\n"
        f"CWE IDs: {req.cwe_ids or 'n/a'}\n"
        f"Target context: {ctx}\n"
        f"Previous attempts (payload → outcome): {attempts or 'none'}\n"
        f"Generate at most {req.max_payloads} payloads (base + bypass variants).\n"
        "Return ONLY the JSON object."
    )
