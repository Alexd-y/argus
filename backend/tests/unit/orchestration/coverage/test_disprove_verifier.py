"""S3 — disprove-verifier unit tests (offline, injectable LLM)."""

from __future__ import annotations

from src.llm.task_router import WRB_ONLY_TASKS, LLMTask
from src.orchestration.coverage import (
    DisproveStatus,
    apply_disprove_cap,
    disprove_candidate,
    status_to_evidence_tier,
)
from src.orchestration.coverage.disprove_verifier import parse_disprove_response
from src.pipeline.contracts.finding_dto import EvidenceTier

_CANDIDATE = {"title": "Reflected XSS in q", "category": "xss", "description": "...", "evidence": "HAR"}


def _fake_llm(reply: str):
    async def _call(system: str, user: str) -> str:
        return reply

    return _call


def test_parse_response():
    assert parse_disprove_response("DISPROVED: yes\nREASON: encoded output") == (
        True,
        "encoded output",
    )
    assert parse_disprove_response("DISPROVED: no\nREASON: genuinely reachable")[0] is False
    # Unparseable -> conservative (not disproved).
    assert parse_disprove_response("whatever")[0] is False


async def test_confirmed_when_not_disproved_and_artifact():
    v = await disprove_candidate(
        _CANDIDATE, has_artifact=True, llm_call=_fake_llm("DISPROVED: no\nREASON: real")
    )
    assert v.status is DisproveStatus.CONFIRMED
    assert status_to_evidence_tier(v.status) is EvidenceTier.CONFIRMED


async def test_needs_validation_when_not_disproved_but_no_artifact():
    v = await disprove_candidate(
        _CANDIDATE, has_artifact=False, llm_call=_fake_llm("DISPROVED: no\nREASON: maybe")
    )
    assert v.status is DisproveStatus.NEEDS_VALIDATION
    assert status_to_evidence_tier(v.status) is EvidenceTier.SUSPECTED


async def test_rejected_when_disproved():
    v = await disprove_candidate(
        _CANDIDATE, has_artifact=True, llm_call=_fake_llm("DISPROVED: yes\nREASON: FP, encoded")
    )
    assert v.status is DisproveStatus.REJECTED
    assert status_to_evidence_tier(v.status) is EvidenceTier.INFORMATIONAL


async def test_fail_closed_when_llm_raises():
    async def _boom(system: str, user: str) -> str:
        raise RuntimeError("wrb down")

    v = await disprove_candidate(_CANDIDATE, has_artifact=True, llm_call=_boom)
    # Never auto-confirms when the refutation pass cannot run.
    assert v.status is DisproveStatus.NEEDS_VALIDATION
    assert v.disproved is False


def test_apply_disprove_cap_is_cap_only():
    from src.orchestration.coverage.disprove_verifier import DisproveVerdict

    disproved = DisproveVerdict(True, DisproveStatus.REJECTED, "fp")
    not_disproved = DisproveVerdict(False, DisproveStatus.CONFIRMED, "real")
    # Disproved caps a would-be EXPLOITED down to SUSPECTED.
    assert apply_disprove_cap(EvidenceTier.EXPLOITED, disproved) is EvidenceTier.SUSPECTED
    # Not disproved never lowers (and never raises).
    assert apply_disprove_cap(EvidenceTier.CONFIRMED, not_disproved) is EvidenceTier.CONFIRMED
    # Already-low tier is never raised by a disprove verdict.
    assert apply_disprove_cap(EvidenceTier.INFORMATIONAL, disproved) is EvidenceTier.INFORMATIONAL


def test_task_is_local_only():
    # WRB-001: the disprove task must be WRB-only (never cloud).
    assert LLMTask.DISPROVE_VERIFICATION in WRB_ONLY_TASKS
