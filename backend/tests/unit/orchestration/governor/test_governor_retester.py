"""S7 — noise governor + retester unit tests (offline)."""

from __future__ import annotations

from src.orchestration.governor import (
    GovernorAction,
    NoiseGovernor,
    RetestOutcome,
    classify_retest,
)
from src.pipeline.contracts.finding_dto import EvidenceTier


# --- noise governor -------------------------------------------------------

def test_allows_within_thresholds():
    gov = NoiseGovernor(max_calls=5, max_cost=1.0, max_consecutive_failures=3)
    d = gov.register(0.1)
    assert d.action is GovernorAction.ALLOW and d.allowed is True


def test_pause_on_call_volume():
    gov = NoiseGovernor(max_calls=3, max_cost=100.0)
    decisions = [gov.register(0.0) for _ in range(4)]
    assert decisions[-1].action is GovernorAction.PAUSE
    assert gov.calls == 4


def test_escalate_on_cost_budget():
    gov = NoiseGovernor(max_calls=100, max_cost=0.5)
    gov.register(0.3)
    d = gov.register(0.3)  # cumulative 0.6 > 0.5
    assert d.action is GovernorAction.ESCALATE
    assert "cost" in d.reason


def test_escalate_on_failure_streak():
    gov = NoiseGovernor(max_consecutive_failures=3)
    gov.register(0.0, failed=True)
    gov.register(0.0, failed=True)
    d = gov.register(0.0, failed=True)
    assert d.action is GovernorAction.ESCALATE
    # A success resets the streak.
    gov.reset()
    assert gov.calls == 0


# --- retester -------------------------------------------------------------

_CONFIRMED = {"category": "sqli", "location": "https://x/a", "severity": "high",
              "evidence_tier": int(EvidenceTier.CONFIRMED)}


def test_reproduced():
    rec = classify_retest(_CONFIRMED, dict(_CONFIRMED), timestamp="2026-11-28T00:00:00Z")
    assert rec.outcome is RetestOutcome.REPRODUCED
    assert rec.closure_status == "open"
    assert rec.timestamp == "2026-11-28T00:00:00Z"


def test_not_reproduced_when_fixed():
    rerun = {"category": "sqli", "location": "https://x/a", "severity": "high"}  # no PoC
    rec = classify_retest(_CONFIRMED, rerun, timestamp="t")
    assert rec.outcome is RetestOutcome.NOT_REPRODUCED
    assert rec.closure_status == "resolved"


def test_changed_when_signature_differs():
    rerun = dict(_CONFIRMED, severity="critical")  # still reproduces, severity changed
    rec = classify_retest(_CONFIRMED, rerun, timestamp="t")
    assert rec.outcome is RetestOutcome.CHANGED
    assert rec.closure_status == "regressed"


def test_regression_newly_reproduces():
    original = {"category": "sqli", "location": "https://x/a", "severity": "high"}  # was not reproducing
    rec = classify_retest(original, _CONFIRMED, timestamp="t")
    assert rec.outcome is RetestOutcome.CHANGED


def test_flags_default_on():
    from src.core.config import settings

    assert settings.retester_enabled is True
    assert settings.noise_governor_enabled is True
    assert settings.hardening_shirudo_enabled is True
    assert settings.obs_sniffnet_enabled is True
