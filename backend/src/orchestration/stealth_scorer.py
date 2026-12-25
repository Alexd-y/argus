"""§10 telemetry review → stealth score (advisory, flag-gated).

Deterministic core: the score derives from payload-delivered (pipeline fact:
verified exploits), detection count, and adjustment axes addressed — the LLM's
self-assessment is NEVER trusted for the number (project-wide evidence
philosophy). The optional LLM pass reviews the telemetry trace (processes,
connections, alerts, sandbox stdout excerpts) and proposes tempo / user_agent /
parent / timing adjustments plus extra detected rule ids — advisory only: it
never blocks, never edits findings, and any LLM failure degrades to the
deterministic score (fail-open).

Lab telemetry sources (Sysmon/SIEM feed, agentic-attack-detections self-check)
populate ``processes``/``connections``/``alerts``/``detections``; until the
host feed is wired, :func:`build_review_telemetry` assembles what the
exploitation phase already has (verified exploit traces) and leaves the feed
keys empty.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

_ADJUSTMENT_KEYS = ("tempo", "user_agent", "parent", "timing")
_TRACE_KEYS = ("stdout", "sandbox_stdout", "output_raw", "poc_curl", "browser_evidence")
_MAX_TRACES = 5
_MAX_TRACE_CHARS = 1200

STEALTH_SYSTEM_PROMPT = (
    "You are a blue-team reviewer for an EDR-monitored lab target.\n"
    "You receive the telemetry trace of an exploitation attempt (processes,\n"
    "connections, alerts, sandbox output excerpts, detection hits). Judge:\n"
    "1. whether the payload actually delivered (shell/access confirmed by evidence);\n"
    "2. which detections fired (rule ids from the trace);\n"
    "3. concrete adjustments that would lower the trace footprint: tempo (rate/\n"
    "   jitter), user_agent, parent process, timing (beacon schedule).\n"
    "ADVISORY only — you never veto, never rewrite findings.\n"
    "NEVER invent detections that are not in the trace.\n"
    'Return JSON: {"delivered": true, "detected": ["rule_id", ...], '
    '"adjustments": {"tempo": "s", "user_agent": "s", "parent": "s", "timing": "s"}, '
    '"notes": "s"}'
)

STEALTH_USER_TEMPLATE = (
    "Review this exploitation telemetry trace (EDR stealth review).\n\n"
    "=== TELEMETRY ===\n{telemetry_json}\n=== END ===\n\n"
    'Return the JSON contract exactly ({{"delivered": ..., "detected": [...], '
    '"adjustments": {{...}}, "notes": "..."}}, omitting empty adjustment axes).'
)


@dataclass(frozen=True)
class StealthReview:
    """One stealth review result (deterministic score + advisory labels)."""

    delivered: bool
    detections: tuple[str, ...]
    adjustments: dict[str, str]
    score: float
    llm_reviewed: bool
    notes: str = ""


def compute_stealth_score(*, delivered: bool, n_detections: int, adjustment_axes: int) -> float:
    """Deterministic 0..1 stealth score — formula is the contract, LLM never sets it.

    base 0.7 (delivered) / 0.2 (not) − 0.1 per detection (cap 0.5) + 0.05 per
    adjustment axis addressed (cap 0.2), clamped to [0, 1].
    """
    base = 0.7 if delivered else 0.2
    penalty = min(0.5, 0.1 * max(0, int(n_detections)))
    credit = min(0.2, 0.05 * max(0, int(adjustment_axes)))
    return round(max(0.0, min(1.0, base - penalty + credit)), 3)


def build_review_telemetry(verified_exploits: list[dict[str, Any]], *, delivered: bool) -> dict:
    """Assemble the telemetry dict from verified exploitation artifacts.

    ``processes``/``connections``/``alerts``/``detections`` stay empty until a
    lab Sysmon/SIEM feed is wired (host phase); ``traces`` carries stdout/
    evidence excerpts of up to :data:`_MAX_TRACES` verified exploits.
    """
    traces: list[dict[str, str]] = []
    for e in (verified_exploits or [])[:_MAX_TRACES]:
        if not isinstance(e, dict):
            continue
        for key in _TRACE_KEYS:
            v = e.get(key)
            if isinstance(v, str) and v.strip():
                traces.append(
                    {
                        "exploit": str(e.get("finding_id") or e.get("target") or "")[:80],
                        "source": key,
                        "text": v[:_MAX_TRACE_CHARS],
                    }
                )
                break
    return {
        "delivered": bool(delivered),
        "processes": [],
        "connections": [],
        "alerts": [],
        "detections": [],
        "traces": traces,
    }


def parse_stealth_response(data: dict[str, Any]) -> tuple[bool, list[str], dict[str, str]]:
    """Sanitize the stealth JSON contract; unknown adjustment keys are dropped."""
    delivered = bool(data.get("delivered"))
    detected: list[str] = []
    for x in data.get("detected") or []:
        if isinstance(x, (str, int)) and str(x).strip():
            detected.append(str(x)[:60])
        if len(detected) >= 20:
            break
    adj_raw = data.get("adjustments") if isinstance(data.get("adjustments"), dict) else {}
    adjustments = {
        k: str(adj_raw.get(k, "")).strip()[:120]
        for k in _ADJUSTMENT_KEYS
        if str(adj_raw.get(k, "")).strip()
    }
    return delivered, detected, adjustments


async def run_stealth_review(
    telemetry: dict[str, Any],
    llm_executor: Any,
    *,
    scan_id: str = "",
) -> StealthReview | None:
    """Run the stealth review; ``None`` only when ``telemetry`` is not a dict.

    ``delivered`` stays pipeline-authoritative (the LLM can add detections and
    adjustments but never flips delivery). Fail-open: LLM/parse errors degrade
    to the deterministic score with ``llm_reviewed=False``.
    """
    if not isinstance(telemetry, dict):
        return None
    delivered = bool(telemetry.get("delivered"))
    detections: list[str] = []
    for d in telemetry.get("detections") or []:
        rule = str(d.get("rule_id") or d) if isinstance(d, dict) else str(d)
        if rule.strip():
            detections.append(rule[:60])
    adjustments: dict[str, str] = {}
    llm_reviewed = False
    notes = ""
    if llm_executor is not None:
        try:
            from src.llm.json_extract import extract_json_object

            user = STEALTH_USER_TEMPLATE.format(
                telemetry_json=json.dumps(telemetry, default=str, ensure_ascii=False)[:40000]
            )
            raw = await llm_executor(STEALTH_SYSTEM_PROMPT, user)
            text = raw.get("content") if isinstance(raw, dict) else str(raw or "")
            data = extract_json_object(text or "")
            if isinstance(data, dict):
                llm_reviewed = True
                _delivered, _detected, adjustments = parse_stealth_response(data)
                detections = sorted(set(detections) | set(_detected))
                notes = str(data.get("notes", ""))[:300]
        except Exception as exc:  # noqa: BLE001 — advisory, never breaks the phase
            logger.warning(
                "stealth_review_llm_failed",
                extra={
                    "event": "stealth_review_llm_failed",
                    "scan_id": scan_id,
                    "error": str(exc)[:200],
                },
            )
    axes = sum(1 for v in adjustments.values() if v)
    score = compute_stealth_score(
        delivered=delivered, n_detections=len(detections), adjustment_axes=axes
    )
    review = StealthReview(
        delivered=delivered,
        detections=tuple(detections),
        adjustments=adjustments,
        score=score,
        llm_reviewed=llm_reviewed,
        notes=notes,
    )
    logger.info(
        "stealth_review_completed",
        extra={
            "event": "stealth_review_completed",
            "scan_id": scan_id,
            "score": score,
            "delivered": delivered,
            "detections": len(detections),
            "llm_reviewed": llm_reviewed,
        },
    )
    return review
