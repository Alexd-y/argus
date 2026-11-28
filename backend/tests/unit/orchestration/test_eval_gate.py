"""S9 — verified_finding_precision rollout gate tests (offline)."""

from __future__ import annotations

from src.orchestration.eval_gate import (
    evaluate_rollout,
    verified_finding_precision,
)
from src.pipeline.contracts.finding_dto import EvidenceTier

_CONF = int(EvidenceTier.CONFIRMED)
_SUSP = int(EvidenceTier.SUSPECTED)


def _f(poc: bool, claimed: bool):
    return {
        "evidence_tier": _CONF if poc else _SUSP,
        "report_status": "confirmed" if claimed else "needs_validation",
        "exploit_demonstrated": poc,
    }


def test_perfect_precision():
    findings = [_f(poc=True, claimed=True), _f(poc=True, claimed=True)]
    pr = verified_finding_precision(findings)
    assert pr.precision == 1.0
    v = evaluate_rollout(pr)
    assert v.passed is True


def test_overclaim_is_false_positive():
    # One confirmed claim WITHOUT a PoC -> false positive -> precision drops.
    findings = [
        _f(poc=True, claimed=True),
        {"report_status": "confirmed", "evidence_tier": _SUSP, "exploit_demonstrated": False},
    ]
    pr = verified_finding_precision(findings)
    assert pr.false_positives == 1
    assert pr.precision == 0.5
    v = evaluate_rollout(pr, min_precision=0.7)
    assert v.passed is False
    assert "precision" in v.reason


def test_gate_blocks_regression():
    baseline = verified_finding_precision([_f(poc=True, claimed=True)])  # precision 1.0
    worse = verified_finding_precision([
        _f(poc=True, claimed=True),
        {"report_status": "confirmed", "evidence_tier": _SUSP},  # FP
    ])  # precision 0.5
    v = evaluate_rollout(worse, baseline, min_precision=0.4)  # passes min, but regresses
    assert v.passed is False
    assert "regress" in v.reason


def test_gate_blocks_high_fp_rate():
    findings = [
        _f(poc=True, claimed=True),
        {"report_status": "confirmed", "evidence_tier": _SUSP},
        {"report_status": "confirmed", "evidence_tier": _SUSP},
    ]
    pr = verified_finding_precision(findings)  # 1 TP, 2 FP -> fp_rate 0.667
    v = evaluate_rollout(pr, min_precision=0.3, max_fp_rate=0.3)
    assert v.passed is False
    assert "false-positive" in v.reason


def test_all_flags_present_and_on():
    # S9 completeness: the full Top-10 flag set exists and defaults on.
    from src.core.config import settings

    for flag in (
        "scanner_trivy_enabled", "audit_coverage_ledger_enabled", "knowledge_bughunter_enabled",
        "reconciliation_enabled", "osint_sherlock_enabled", "dast_caido_proxy_enabled",
        "recon_openapi_ingest_enabled", "sast_codex_enabled", "retester_enabled",
        "noise_governor_enabled", "hardening_shirudo_enabled", "obs_sniffnet_enabled",
    ):
        assert getattr(settings, flag) is True, flag
