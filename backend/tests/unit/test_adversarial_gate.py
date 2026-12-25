"""§12.7 adversarial finding gate unit tests — pure parsing + advisory annotation."""

from __future__ import annotations

import json

import pytest
from src.core.config import settings
from src.orchestration.adversarial_gate import (
    build_gate_prompt,
    parse_gate_response,
    run_adversarial_gate,
    score_from_axes,
    select_top_by_severity,
)


def _f(fid: str, sev: str, title: str = "t") -> dict:
    return {"finding_id": fid, "severity": sev, "title": title, "description": "d"}


def test_gate_flag_defaults_off():
    assert settings.argus_adversarial_gate_enabled is False


def test_select_top_by_severity_orders_and_caps():
    findings = [_f("f1", "low"), _f("f2", "critical"), _f("f3", "medium"), _f("f4", "high")]
    top = select_top_by_severity(findings, 3)
    assert [f["finding_id"] for _, f in top] == ["f2", "f4", "f3"]
    assert select_top_by_severity(findings, 0) == []
    assert len(select_top_by_severity(findings, 99)) == 4


def test_score_from_axes_deterministic():
    assert (
        score_from_axes(
            dict.fromkeys(
                ("reproducibility", "evidence", "severity", "duplicate", "false_positive"), "pass"
            )
        )
        == 1.0
    )
    mixed = {
        "reproducibility": "pass",
        "evidence": "unclear",
        "severity": "pass",
        "duplicate": "pass",
        "false_positive": "fail",
    }
    # (1 + 0.5 + 1 + 1 + 0) / 5 = 0.7
    assert score_from_axes(mixed) == 0.7
    # Missing axes count as unclear (0.5) — never trusted as pass.
    assert score_from_axes({}) == 0.5


def test_build_gate_prompt_contains_slimmed_findings():
    findings = [_f("f1", "high", title="SQLi in login")]
    system, user = build_gate_prompt(findings)
    assert "adversarial" in system.lower()
    assert "SQLi in login" in user
    assert "f1" in user


def test_parse_gate_response_sanitizes():
    findings = [_f("f1", "high"), _f("f2", "low")]
    data = {
        "verdicts": [
            {
                "index": 0,
                "finding_id": "f1",
                "axes": {
                    "reproducibility": "PASS",
                    "evidence": "bogus",
                    "severity": "pass",
                    "duplicate": "pass",
                    "false_positive": "pass",
                },
                "overall": "CONFIRMED",
                "note": "ok",
            },
            {"index": 99, "axes": {}, "overall": "confirmed"},  # out of range → skipped
            {"index": 1, "overall": "weird"},  # invalid overall → inconclusive
            "not-a-dict",  # skipped
        ]
    }
    labels = parse_gate_response(data, findings)
    assert len(labels) == 2
    assert labels[0].finding_id == "f1"
    assert labels[0].axes["reproducibility"] == "pass"
    assert labels[0].axes["evidence"] == "unclear"  # bogus → unclear
    assert labels[0].overall == "confirmed"
    assert labels[1].overall == "inconclusive"
    assert labels[1].score == 0.5


@pytest.mark.asyncio
async def test_run_gate_annotates_findings_in_place():
    findings = [_f("f1", "high"), _f("f2", "low")]
    payload = {
        "verdicts": [
            {
                "index": 0,
                "finding_id": "f1",
                "axes": dict.fromkeys(
                    ("reproducibility", "evidence", "severity", "duplicate", "false_positive"),
                    "pass",
                ),
                "overall": "confirmed",
                "note": "solid",
            }
        ]
    }

    async def _executor(system: str, user: str) -> dict:
        assert "FINDINGS" in user
        return {"content": json.dumps(payload)}

    summary = await run_adversarial_gate(findings, _executor, top_n=5, scan_id="s1")
    assert summary["reviewed"] == 1
    assert summary["labeled"] == 1
    assert findings[0]["adversarial_score"] == 1.0
    assert findings[0]["advisory_gate"]["overall"] == "confirmed"
    # Untouched finding (not in verdicts) keeps no gate keys.
    assert "advisory_gate" not in findings[1]


@pytest.mark.asyncio
async def test_run_gate_fail_open_on_executor_error():
    findings = [_f("f1", "high")]

    async def _boom(system: str, user: str) -> dict:
        raise RuntimeError("llm down")

    summary = await run_adversarial_gate(findings, _boom, scan_id="s1")
    assert "error" in summary
    assert "advisory_gate" not in findings[0]
    assert "adversarial_score" not in findings[0]


@pytest.mark.asyncio
async def test_run_gate_noop_without_executor():
    findings = [_f("f1", "high")]
    summary = await run_adversarial_gate(findings, None)
    assert summary == {"reviewed": 0, "labeled": 0, "scored": 0}
