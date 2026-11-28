"""Rollout eval gate — S9.

The S9 acceptance: no Top-10 feature is promoted (flag -> True in production)
without passing the ``verified_finding_precision`` gate — enabling it must not
regress precision and must keep the false-positive rate within bound.

This module reuses the existing ``reports.provability_metrics.precision_recall``
to compute ``verified_finding_precision`` (a finding counts as a true positive
only when it carries a reproducible PoC — the no-exploit-no-report invariant) and
layers a rollout decision on top. Pure logic — fully unit-testable.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.pipeline.contracts.finding_dto import EvidenceTier
from src.reports.provability_metrics import PrecisionRecall, precision_recall

_CONFIRMED_TIERS = {int(EvidenceTier.CONFIRMED), int(EvidenceTier.EXPLOITED)}


def _has_poc(finding: dict) -> bool:
    tier = finding.get("evidence_tier")
    tier_ok = isinstance(tier, (int, float)) and int(tier) in _CONFIRMED_TIERS
    return bool(finding.get("exploit_demonstrated") or finding.get("has_poc") or tier_ok)


def _claimed_confirmed(finding: dict) -> bool:
    status = str(finding.get("report_status") or finding.get("status") or "").lower()
    return status in {"confirmed", "exploited"} or _claimed_tier(finding)


def _claimed_tier(finding: dict) -> bool:
    tier = finding.get("claimed_evidence_tier", finding.get("evidence_tier"))
    return isinstance(tier, (int, float)) and int(tier) in _CONFIRMED_TIERS


def verified_finding_precision(findings: list[dict]) -> PrecisionRecall:
    """Precision/recall of CONFIRMED claims vs findings that actually have a PoC.

    ``detected`` = findings the pipeline claimed CONFIRMED/EXPLOITED.
    ``ground_truth`` = findings carrying a reproducible PoC.
    A confirmed claim without a PoC is a false positive (over-claim).
    """
    detected = {i for i, f in enumerate(findings) if _claimed_confirmed(f)}
    ground_truth = {i for i, f in enumerate(findings) if _has_poc(f)}
    return precision_recall(detected=detected, ground_truth=ground_truth)


@dataclass(frozen=True)
class RolloutVerdict:
    passed: bool
    precision: float
    baseline_precision: float
    false_positive_rate: float
    reason: str


def evaluate_rollout(
    measured: PrecisionRecall,
    baseline: PrecisionRecall | None = None,
    *,
    min_precision: float = 0.7,
    max_fp_rate: float = 0.3,
    max_regression: float = 0.0,
) -> RolloutVerdict:
    """Decide whether a feature flag may be promoted to True.

    Passes iff precision >= ``min_precision`` AND precision does not regress more
    than ``max_regression`` below the baseline AND the false-positive rate is
    within ``max_fp_rate``.
    """
    total_claims = measured.true_positives + measured.false_positives
    fp_rate = measured.false_positives / total_claims if total_claims else 0.0
    base_p = baseline.precision if baseline is not None else 0.0

    if measured.precision < min_precision:
        return RolloutVerdict(
            False, measured.precision, base_p, fp_rate,
            f"precision {measured.precision:.3f} < min {min_precision:.3f}",
        )
    if baseline is not None and measured.precision < base_p - max_regression:
        return RolloutVerdict(
            False, measured.precision, base_p, fp_rate,
            f"precision regressed {base_p:.3f} -> {measured.precision:.3f}",
        )
    if fp_rate > max_fp_rate:
        return RolloutVerdict(
            False, measured.precision, base_p, fp_rate,
            f"false-positive rate {fp_rate:.3f} > max {max_fp_rate:.3f}",
        )
    return RolloutVerdict(
        True, measured.precision, base_p, fp_rate, "precision gate passed"
    )
