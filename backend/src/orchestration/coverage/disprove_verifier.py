"""Disprove-verifier — S3.

A fresh **local-only** LLM pass whose single job is to try to *refute* a
candidate finding ("find a reason why this is NOT a vulnerability"). The result
caps the evidence tier; it can never raise it (R-5.1.6 cap-only invariant).

Decision table (prompt S3):
    not disproved AND has_artifact  -> CONFIRMED
    not disproved AND no artifact   -> NEEDS_VALIDATION
    disproved (any)                 -> REJECTED

Status <-> evidence tier:
    REJECTED          -> INFORMATIONAL (effectively dropped from paid report)
    NEEDS_VALIDATION  -> SUSPECTED
    CONFIRMED         -> CONFIRMED

# clean-room reimpl, concept from cloudflare/security-audit-skill (MIT)

WRB-001: the real LLM path uses ``LLMTask.DISPROVE_VERIFICATION`` which is kept
out of every cloud task-set, so it routes to WhiteRabbitNeo/local only and fails
closed if local inference is unavailable. The ``llm_call`` is injectable so the
pure decision logic is unit-testable without any model.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum

from src.pipeline.contracts.finding_dto import EvidenceTier

#: (system_prompt, user_prompt) -> model text.
LLMCall = Callable[[str, str], Awaitable[str]]


class DisproveStatus(StrEnum):
    CONFIRMED = "confirmed"
    NEEDS_VALIDATION = "needs_validation"
    REJECTED = "rejected"


@dataclass(frozen=True)
class DisproveVerdict:
    disproved: bool
    status: DisproveStatus
    reason: str
    raw: str = ""


_SYSTEM_PROMPT = (
    "You are an adversarial security reviewer. Your ONLY job is to find a concrete, "
    "technical reason why the candidate finding below is NOT a real, exploitable "
    "vulnerability (false positive, benign behaviour, out of scope, unreachable code, "
    "already mitigated, or lacking impact). Be skeptical. If after genuine effort you "
    "cannot refute it, say so plainly.\n\n"
    "Answer in EXACTLY this shape:\n"
    "DISPROVED: <yes|no>\n"
    "REASON: <one or two sentences>\n"
)

_DISPROVED_RE = re.compile(r"DISPROVED\s*:\s*(yes|no|true|false)", re.IGNORECASE)
_REASON_RE = re.compile(r"REASON\s*:\s*(.+)", re.IGNORECASE | re.DOTALL)


def _build_user_prompt(candidate: dict) -> str:
    title = str(candidate.get("title") or candidate.get("value") or "")[:300]
    category = str(candidate.get("category") or candidate.get("vuln_class") or "")[:60]
    description = str(candidate.get("description") or "")[:2000]
    evidence = str(candidate.get("evidence") or candidate.get("evidence_summary") or "")[:2000]
    return (
        f"CANDIDATE CLASS: {category}\n"
        f"CANDIDATE TITLE: {title}\n"
        f"DESCRIPTION: {description}\n"
        f"EVIDENCE COLLECTED: {evidence or '(none)'}\n"
    )


def parse_disprove_response(text: str) -> tuple[bool, str]:
    """Parse the model text into (disproved, reason). Conservative fallback.

    If the model does not emit a parseable DISPROVED line we return
    ``disproved=False`` (we never *fabricate* a refutation) but the caller keeps
    it at NEEDS_VALIDATION unless an artifact is present.
    """
    raw = text or ""
    m = _DISPROVED_RE.search(raw)
    disproved = False
    if m:
        disproved = m.group(1).lower() in {"yes", "true"}
    reason_m = _REASON_RE.search(raw)
    reason = (reason_m.group(1).strip() if reason_m else raw.strip())[:500]
    return disproved, reason


def _decide(disproved: bool, *, has_artifact: bool) -> DisproveStatus:
    if disproved:
        return DisproveStatus.REJECTED
    if has_artifact:
        return DisproveStatus.CONFIRMED
    return DisproveStatus.NEEDS_VALIDATION


def status_to_evidence_tier(status: DisproveStatus) -> EvidenceTier:
    return {
        DisproveStatus.REJECTED: EvidenceTier.INFORMATIONAL,
        DisproveStatus.NEEDS_VALIDATION: EvidenceTier.SUSPECTED,
        DisproveStatus.CONFIRMED: EvidenceTier.CONFIRMED,
    }[status]


def apply_disprove_cap(tier: EvidenceTier, verdict: DisproveVerdict) -> EvidenceTier:
    """Cap-only: a disproved candidate can only LOWER the tier (ceiling SUSPECTED).

    Never raises a tier. If the verdict did not disprove, the tier is unchanged.
    """
    if verdict.disproved:
        return EvidenceTier(min(int(tier), int(EvidenceTier.SUSPECTED)))
    return tier


async def disprove_candidate(
    candidate: dict,
    *,
    has_artifact: bool,
    llm_call: LLMCall | None = None,
    scan_id: str | None = None,
    phase: str = "vuln_analysis",
) -> DisproveVerdict:
    """Run the disprove pass over ``candidate``. ``llm_call`` is injectable."""
    call = llm_call or _default_local_llm_call(scan_id=scan_id, phase=phase)
    user_prompt = _build_user_prompt(candidate)
    try:
        raw = await call(_SYSTEM_PROMPT, user_prompt)
    except Exception:
        # Fail-closed to NEEDS_VALIDATION: if we cannot run the refutation pass,
        # we never auto-confirm.
        return DisproveVerdict(
            disproved=False,
            status=DisproveStatus.NEEDS_VALIDATION,
            reason="disprove pass unavailable",
            raw="",
        )
    disproved, reason = parse_disprove_response(raw)
    status = _decide(disproved, has_artifact=has_artifact)
    return DisproveVerdict(disproved=disproved, status=status, reason=reason, raw=raw)


def _default_local_llm_call(*, scan_id: str | None, phase: str) -> LLMCall:
    """Build the real WRB-001 local-only caller (lazy import to stay test-light)."""

    async def _call(system_prompt: str, user_prompt: str) -> str:
        from src.llm.facade import call_llm_unified
        from src.llm.task_router import LLMTask

        return await call_llm_unified(
            system_prompt,
            user_prompt,
            task=LLMTask.DISPROVE_VERIFICATION,
            preferred_alias="security_reasoner",
            scan_id=scan_id,
            phase=phase,
            temperature=0.0,
        )

    return _call
