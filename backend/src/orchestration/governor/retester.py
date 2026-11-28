"""Retester — S7.

Re-run a finding and record whether it still reproduces. Revives the intent of
the dormant ``retest_manager`` with a pure classifier that compares the original
finding signal against a re-run signal and produces
``reproduced | not_reproduced | changed`` plus a closure-status hint for
``reports/llm_remediation/closure_status``.

# clean-room reimpl, concept from BaaRai/ARTEX (AGPL), no code copied

Pure + deterministic: the timestamp is INJECTED by the caller (no wall-clock),
so the classifier is fully unit-testable.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from src.pipeline.contracts.finding_dto import EvidenceTier

_CONFIRMED_TIERS = {int(EvidenceTier.CONFIRMED), int(EvidenceTier.EXPLOITED)}


class RetestOutcome(StrEnum):
    REPRODUCED = "reproduced"
    NOT_REPRODUCED = "not_reproduced"
    CHANGED = "changed"


@dataclass(frozen=True)
class RetestRecord:
    outcome: RetestOutcome
    timestamp: str
    reason: str
    closure_status: str


def _reproduces(finding: dict) -> bool:
    tier = finding.get("evidence_tier")
    tier_ok = isinstance(tier, (int, float)) and int(tier) in _CONFIRMED_TIERS
    return bool(finding.get("exploit_demonstrated") or finding.get("has_poc") or tier_ok)


def _signature(finding: dict) -> tuple[str, str, str]:
    return (
        str(finding.get("category") or finding.get("vuln_type") or "").strip().lower(),
        str(finding.get("location") or finding.get("value") or "").strip().lower(),
        str(finding.get("severity") or "").strip().lower(),
    )


def closure_for_outcome(outcome: RetestOutcome) -> str:
    """Map a retest outcome to a closure_status hint."""
    return {
        RetestOutcome.REPRODUCED: "open",
        RetestOutcome.NOT_REPRODUCED: "resolved",
        RetestOutcome.CHANGED: "regressed",
    }[outcome]


def classify_retest(original: dict, rerun: dict, *, timestamp: str) -> RetestRecord:
    """Classify a re-run against the original finding (deterministic)."""
    orig_poc = _reproduces(original)
    rerun_poc = _reproduces(rerun)

    if orig_poc and rerun_poc:
        if _signature(original) == _signature(rerun):
            outcome, reason = RetestOutcome.REPRODUCED, "signal and signature unchanged"
        else:
            outcome, reason = RetestOutcome.CHANGED, "still reproduces but signature changed"
    elif orig_poc and not rerun_poc:
        outcome, reason = RetestOutcome.NOT_REPRODUCED, "no longer reproduces (likely fixed)"
    elif not orig_poc and rerun_poc:
        outcome, reason = RetestOutcome.CHANGED, "now reproduces (regression / newly exploitable)"
    else:
        outcome, reason = RetestOutcome.NOT_REPRODUCED, "did not reproduce in either run"

    return RetestRecord(
        outcome=outcome,
        timestamp=str(timestamp),
        reason=reason,
        closure_status=closure_for_outcome(outcome),
    )
