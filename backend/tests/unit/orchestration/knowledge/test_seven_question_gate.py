"""S4 — 7-Question Gate + BugHunter playbook registry tests (offline)."""

from __future__ import annotations

from src.orchestration.knowledge import (
    GateQuestion,
    SevenQuestionGate,
    gate_confirmation_tier,
)
from src.orchestration.knowledge.bughunter_playbooks import (
    compute_manifest,
    load_playbook,
    playbook_for_category,
    verify_manifest,
)
from src.pipeline.contracts.finding_dto import EvidenceTier

_GATE = SevenQuestionGate()


def _finding(**kw):
    base = {"category": "sqli", "severity": "high", "exploit_demonstrated": True}
    base.update(kw)
    return base


def test_strong_finding_passes_all_seven():
    res = _GATE.evaluate(_finding())
    assert res.passed is True
    assert res.failed == []
    assert res.answers[GateQuestion.Q1_POC] is True
    assert res.answers[GateQuestion.Q7_TRIAGER_PLAUSIBLE] is True


def test_no_poc_fails_q1_and_q7():
    res = _GATE.evaluate(_finding(exploit_demonstrated=False, evidence_tier=int(EvidenceTier.SUSPECTED)))
    assert res.passed is False
    assert GateQuestion.Q1_POC in res.failed
    assert GateQuestion.Q7_TRIAGER_PLAUSIBLE in res.failed


def test_rejected_class_fails_q6():
    res = _GATE.evaluate(_finding(category="self_xss"))
    assert res.answers[GateQuestion.Q6_NOT_REJECTED] is False
    assert res.passed is False


def test_low_impact_informational_fails_q3():
    res = _GATE.evaluate(_finding(category="info", severity="informational", exploit_demonstrated=False))
    assert res.answers[GateQuestion.Q3_CONCRETE_IMPACT] is False


def test_scope_and_dedup_injectable():
    res = _GATE.evaluate(_finding(), scope_check=lambda f: False)
    assert res.answers[GateQuestion.Q4_IN_SCOPE] is False
    assert res.passed is False
    res2 = _GATE.evaluate(_finding(), dedup_check=lambda f: False)
    assert res2.answers[GateQuestion.Q5_NOT_DUPLICATE] is False


def test_gate_confirmation_is_cap_only():
    # Failing gate caps EXPLOITED down to SUSPECTED.
    weak = _finding(exploit_demonstrated=False, category="self_xss", severity="low")
    assert gate_confirmation_tier(weak, EvidenceTier.EXPLOITED) is EvidenceTier.SUSPECTED
    # Passing gate leaves the tier unchanged (never raises).
    strong = _finding()
    assert gate_confirmation_tier(strong, EvidenceTier.CONFIRMED) is EvidenceTier.CONFIRMED
    # Never raises a low tier.
    assert gate_confirmation_tier(weak, EvidenceTier.INFORMATIONAL) is EvidenceTier.INFORMATIONAL


def test_playbook_mapping_and_load():
    assert playbook_for_category("sqli") == "hunt-sqli"
    assert playbook_for_category("nosqli") == "hunt-sqli"
    assert playbook_for_category("unknown_class") is None
    text = load_playbook("sqli")
    assert text and "sqli" in text.lower()


def test_playbook_manifest_integrity():
    # Every vendored playbook is listed and matches its sha256 (no drift).
    assert verify_manifest() == []
    assert len(compute_manifest()) >= 10
