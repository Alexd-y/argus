"""7-Question Gate — S4 structural pre-submit gate over the arbiter.

# clean-room reimpl, concept from elementalsouls/Claude-BugHunter (MIT + CC BY 4.0)
# Attribution: Sachin Sharma — see third_party/Claude-BugHunter/ATTRIBUTION.md

The gate encodes the BugHunter "7-Question Gate" as deterministic predicates over
a finding dict. A candidate of class X is NOT allowed to reach CONFIRMED until all
seven questions pass; a failure caps the evidence tier (cap-only, never raises).

    Q1  Can I exploit this RIGHT NOW with a real PoC?        (hard gate)
    Q2  Does it affect a REAL user who took NO unusual action?
    Q3  Is the impact concrete (money, PII, ATO, RCE)?
    Q4  Is this in scope per the program policy?             (injectable)
    Q5  Not a known duplicate?                               (injectable)
    Q6  Not on the "always rejected" class list?
    Q7  Would a triager say "yes, that's a real bug"?        (derived)

Pure logic (no I/O) — fully unit-testable. ``scope_check`` / ``dedup_check`` are
injectable callables; absent, they default to pass (the gate never blocks on a
signal it was not given, except Q1/Q3/Q6 which are intrinsic to the finding).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from src.pipeline.contracts.finding_dto import EvidenceTier

_CONFIRMED_TIERS = {int(EvidenceTier.CONFIRMED), int(EvidenceTier.EXPLOITED)}

#: Classes that bug-bounty programs almost always reject on their own (Q6).
_ALWAYS_REJECTED = frozenset(
    {
        "self_xss",
        "self-xss",
        "missing_security_headers",
        "clickjacking_no_impact",
        "verbose_error",
        "banner_disclosure",
        "best_practice",
        "informational",
        "info",
    }
)

#: Classes whose impact is intrinsically concrete when present (Q3).
_HIGH_IMPACT_CLASSES = frozenset(
    {
        "sqli", "nosqli", "rce", "cmdi", "ssrf", "ssti", "xxe", "lfi", "idor",
        "auth", "jwt", "deserialization", "secret_leak", "supply_chain",
    }
)

#: Classes that require victim interaction / unusual action (Q2 scrutiny).
_INTERACTION_CLASSES = frozenset({"csrf", "clickjacking", "open_redirect", "html_injection"})


class GateQuestion(StrEnum):
    Q1_POC = "q1_exploitable_poc"
    Q2_REAL_USER = "q2_real_user"
    Q3_CONCRETE_IMPACT = "q3_concrete_impact"
    Q4_IN_SCOPE = "q4_in_scope"
    Q5_NOT_DUPLICATE = "q5_not_duplicate"
    Q6_NOT_REJECTED = "q6_not_rejected_class"
    Q7_TRIAGER_PLAUSIBLE = "q7_triager_plausible"


@dataclass(frozen=True)
class GateResult:
    passed: bool
    answers: dict[str, bool]
    failed: list[str]


def _norm(value: object) -> str:
    return str(value or "").strip().lower()


def _has_poc(finding: dict) -> bool:
    tier = finding.get("evidence_tier")
    tier_ok = isinstance(tier, (int, float)) and int(tier) in _CONFIRMED_TIERS
    return bool(finding.get("exploit_demonstrated") or finding.get("proof_of_concept")
                or finding.get("has_poc") or tier_ok)


def _concrete_impact(finding: dict) -> bool:
    sev = _norm(finding.get("severity"))
    if sev in {"critical", "high", "medium"}:
        return True
    category = _norm(finding.get("category") or finding.get("vuln_type") or finding.get("type"))
    return category in _HIGH_IMPACT_CLASSES


class SevenQuestionGate:
    """Evaluate the 7-Question Gate against a finding dict."""

    def evaluate(
        self,
        finding: dict,
        *,
        scope_check: Callable[[dict], bool] | None = None,
        dedup_check: Callable[[dict], bool] | None = None,
    ) -> GateResult:
        category = _norm(finding.get("category") or finding.get("vuln_type") or finding.get("type"))

        answers: dict[str, bool] = {}
        answers[GateQuestion.Q1_POC] = _has_poc(finding)
        # Q2: assume real-user impact unless the class intrinsically needs unusual
        # interaction AND the finding has not demonstrated a realistic trigger.
        answers[GateQuestion.Q2_REAL_USER] = (
            category not in _INTERACTION_CLASSES
            or bool(finding.get("realistic_trigger") or finding.get("exploit_demonstrated"))
        )
        answers[GateQuestion.Q3_CONCRETE_IMPACT] = _concrete_impact(finding)
        answers[GateQuestion.Q4_IN_SCOPE] = scope_check(finding) if scope_check else True
        answers[GateQuestion.Q5_NOT_DUPLICATE] = dedup_check(finding) if dedup_check else True
        answers[GateQuestion.Q6_NOT_REJECTED] = category not in _ALWAYS_REJECTED
        # Q7 is derived: a triager says yes when it is both exploitable and impactful,
        # in scope, and not a rejected class.
        answers[GateQuestion.Q7_TRIAGER_PLAUSIBLE] = (
            answers[GateQuestion.Q1_POC]
            and answers[GateQuestion.Q3_CONCRETE_IMPACT]
            and answers[GateQuestion.Q4_IN_SCOPE]
            and answers[GateQuestion.Q6_NOT_REJECTED]
        )

        failed = [q for q, ok in answers.items() if not ok]
        return GateResult(passed=not failed, answers=answers, failed=failed)


def gate_confirmation_tier(
    finding: dict,
    current_tier: EvidenceTier,
    *,
    scope_check: Callable[[dict], bool] | None = None,
    dedup_check: Callable[[dict], bool] | None = None,
) -> EvidenceTier:
    """Cap-only: if the 7-Question Gate fails, the tier cannot exceed SUSPECTED.

    Never raises a tier. Passing the gate leaves ``current_tier`` unchanged.
    """
    result = SevenQuestionGate().evaluate(
        finding, scope_check=scope_check, dedup_check=dedup_check
    )
    if result.passed:
        return current_tier
    return EvidenceTier(min(int(current_tier), int(EvidenceTier.SUSPECTED)))
