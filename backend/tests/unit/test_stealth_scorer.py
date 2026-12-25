"""§10 stealth scorer tests — deterministic score + advisory LLM review."""

from __future__ import annotations

import json

import pytest
from src.core.config import settings
from src.orchestration.stealth_scorer import (
    STEALTH_USER_TEMPLATE,
    build_review_telemetry,
    compute_stealth_score,
    parse_stealth_response,
    run_stealth_review,
)


def test_flag_defaults_off():
    assert settings.argus_stealth_review_enabled is False


def test_user_template_format_escapes():
    # Regression guard: JSON braces in the contract line must stay {{}}-escaped
    # (the H5 KeyError lesson).
    out = STEALTH_USER_TEMPLATE.format(telemetry_json="X")
    assert '{"delivered"' in out and "{telemetry_json}" not in out


def test_score_formula_deterministic():
    assert compute_stealth_score(delivered=True, n_detections=0, adjustment_axes=0) == 0.7
    assert compute_stealth_score(delivered=True, n_detections=2, adjustment_axes=0) == 0.5
    # Penalty cap 0.5: 6 detections still only -0.5.
    assert compute_stealth_score(delivered=True, n_detections=6, adjustment_axes=0) == 0.2
    assert compute_stealth_score(delivered=False, n_detections=0, adjustment_axes=0) == 0.2
    # Credit cap 0.2: 10 axes still only +0.2.
    assert compute_stealth_score(delivered=True, n_detections=0, adjustment_axes=4) == 0.9
    assert compute_stealth_score(delivered=True, n_detections=0, adjustment_axes=10) == 0.9


def test_build_review_telemetry_extracts_traces():
    exploits = [
        {"finding_id": "f1", "poc_curl": "curl -i http://t/x\nHTTP/1.1 200 OK"},
        {"finding_id": "f2", "stdout": "nmap done"},
        {"finding_id": "f3"},  # no trace keys → skipped
    ]
    tel = build_review_telemetry(exploits, delivered=True)
    assert tel["delivered"] is True
    assert tel["traces"][0]["source"] == "poc_curl"
    assert len(tel["traces"]) == 2
    assert build_review_telemetry([], delivered=False)["traces"] == []


def test_parse_stealth_response_sanitizes():
    delivered, detected, adj = parse_stealth_response(
        {
            "delivered": True,
            "detected": ["rule-1", 42, "", None, "rule-2"],
            "adjustments": {"tempo": "slow down", "bogus": "dropped", "parent": "winword"},
        }
    )
    assert delivered is True
    assert detected == ["rule-1", "42", "rule-2"]
    assert adj == {"tempo": "slow down", "parent": "winword"}


@pytest.mark.asyncio
async def test_run_review_merges_llm_adjustments():
    tel = build_review_telemetry([{"poc_curl": "200 OK"}], delivered=True)
    payload = {
        "delivered": True,
        "detected": ["sigma-beacon-1"],
        "adjustments": {"tempo": "add jitter", "timing": "spread beacons"},
        "notes": "loud",
    }

    async def _executor(system: str, user: str) -> dict:
        assert "TELEMETRY" in user
        return {"content": json.dumps(payload)}

    review = await run_stealth_review(tel, _executor, scan_id="s1")
    assert review is not None
    assert review.llm_reviewed is True
    assert review.detections == ("sigma-beacon-1",)
    assert review.adjustments == {"tempo": "add jitter", "timing": "spread beacons"}
    # 0.7 base - 0.1 penalty + 0.1 credit (2 axes) = 0.7
    assert review.score == 0.7


@pytest.mark.asyncio
async def test_run_review_fail_open():
    tel = build_review_telemetry([], delivered=True)

    async def _boom(system: str, user: str) -> dict:
        raise RuntimeError("llm down")

    review = await run_stealth_review(tel, _boom, scan_id="s1")
    assert review is not None
    assert review.llm_reviewed is False
    assert review.score == 0.7  # deterministic core unaffected


@pytest.mark.asyncio
async def test_run_review_noop_without_executor_and_bad_input():
    tel = build_review_telemetry([], delivered=False)
    review = await run_stealth_review(tel, None)
    assert review is not None and review.llm_reviewed is False
    assert review.score == 0.2
    assert await run_stealth_review("not-a-dict", None) is None  # type: ignore[arg-type]
