"""§12.7 adversarial finding gate — 5-axis ADVISORY re-check (plan 2026-12-22).

A critic re-verifies each finding on five axes (reproducibility, evidence,
severity calibration, duplicate, false_positive) and returns per-finding
labels. Advisory only: labels + a deterministic ``adversarial_score`` ride the
finding dicts into the persisted Finding row (``state_machine`` maps the
``adversarial_score`` dict key) and the report — nothing is blocked or
deleted. ``validation`` is NOT touched (R-5.1.4: it stays a pure derivation of
the canonical evidence tier).

The score is computed deterministically from the axis verdicts (pass=1.0,
unclear=0.5, fail=0.0, mean) — the LLM's self-assessed confidence is never
trusted, matching the project-wide evidence philosophy.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

_GATE_AXES = ("reproducibility", "evidence", "severity", "duplicate", "false_positive")
_AXIS_SCORE = {"pass": 1.0, "unclear": 0.5, "fail": 0.0}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_DEFAULT_TOP_N = 10
#: Hard cap on findings sent to the gate in one pass (prompt budget).
_MAX_PROMPT_FINDINGS = 30

GATE_SYSTEM_PROMPT = (
    "You are an adversarial finding gate re-verifying penetration-test findings.\n"
    "For EACH finding judge five axes strictly:\n"
    "1. reproducibility — can the issue be reproduced from the stated evidence?\n"
    "2. evidence — does the cited evidence actually support the claim?\n"
    "3. severity — is the severity calibrated to real impact (not inflated)?\n"
    "4. duplicate — is this a duplicate of another listed finding?\n"
    "5. false_positive — is this likely a false positive?\n"
    "Axis verdicts: pass | unclear | fail. For duplicate/false_positive, 'fail' "
    "means the finding IS a duplicate / IS a false positive.\n"
    "NEVER invent findings; only judge the listed ones. Be terse.\n"
    'Return JSON: {"verdicts": [{"index": 0, "finding_id": "s", "axes": '
    '{"reproducibility": "pass", "evidence": "unclear", "severity": "pass", '
    '"duplicate": "pass", "false_positive": "pass"}, "overall": '
    '"confirmed|suspected|inconclusive|rejected", "note": "s"}]}'
)

GATE_USER_TEMPLATE = (
    "Re-verify these findings adversarially (5-axis gate).\n\n"
    "=== FINDINGS ===\n{findings_json}\n=== END ===\n\n"
    'Return the JSON contract exactly ({{"verdicts": [...]}}), one entry per '
    "finding index."
)


@dataclass(frozen=True)
class GateLabel:
    """One parsed gate verdict (advisory label for a single finding)."""

    index: int
    finding_id: str
    axes: dict[str, str]
    overall: str
    note: str
    score: float  # deterministic 0..1 from axis verdicts


def select_top_by_severity(findings: list[Any], n: int) -> list[tuple[int, Any]]:
    """(index, finding) pairs of the n highest-severity findings (stable order)."""
    ranked = sorted(
        enumerate(findings),
        key=lambda p: (
            _SEVERITY_RANK.get(str(p[1].get("severity", "")).lower(), 0)
            if isinstance(p[1], dict)
            else 0
        ),
        reverse=True,
    )
    return ranked[: max(0, int(n))]


def score_from_axes(axes: dict[str, str]) -> float:
    """Deterministic 0..1 score: pass=1.0, unclear=0.5, fail=0.0, mean over axes."""
    vals = [_AXIS_SCORE.get(str(axes.get(a, "")).lower(), 0.5) for a in _GATE_AXES]
    return round(sum(vals) / len(vals), 3)


def _slim_for_gate(findings: list[Any]) -> list[dict[str, Any]]:
    slim: list[dict[str, Any]] = []
    for i, f in enumerate(findings[:_MAX_PROMPT_FINDINGS]):
        if not isinstance(f, dict):
            continue
        slim.append(
            {
                "index": i,
                "finding_id": f.get("finding_id") or f.get("id") or "",
                "title": str(f.get("title", ""))[:200],
                "severity": f.get("severity", ""),
                "confidence": f.get("confidence", ""),
                "evidence_quality": f.get("evidence_quality", ""),
                "description": str(f.get("description", ""))[:300],
            }
        )
    return slim


def build_gate_prompt(findings: list[Any]) -> tuple[str, str]:
    """Build (system, user) prompts for the 5-axis gate."""
    findings_json = json.dumps(_slim_for_gate(findings), default=str, ensure_ascii=False)
    return GATE_SYSTEM_PROMPT, GATE_USER_TEMPLATE.format(findings_json=findings_json[:50000])


def parse_gate_response(data: dict[str, Any], findings: list[Any]) -> list[GateLabel]:
    """Parse the gate JSON contract; out-of-range/invalid entries are skipped."""
    out: list[GateLabel] = []
    for item in data.get("verdicts") or []:
        if not isinstance(item, dict):
            continue
        try:
            idx = int(item.get("index", -1))
        except (TypeError, ValueError):
            continue
        if idx < 0 or idx >= len(findings):
            continue
        axes_raw = item.get("axes") if isinstance(item.get("axes"), dict) else {}
        axes = {a: str(axes_raw.get(a, "unclear")).strip().lower()[:10] for a in _GATE_AXES}
        for a in _GATE_AXES:
            if axes[a] not in _AXIS_SCORE:
                axes[a] = "unclear"
        overall = str(item.get("overall", "inconclusive")).strip().lower()
        if overall not in ("confirmed", "suspected", "inconclusive", "rejected"):
            overall = "inconclusive"
        fid = str(item.get("finding_id") or "")
        if not fid and isinstance(findings[idx], dict):
            fid = str(findings[idx].get("finding_id") or findings[idx].get("id") or "")
        out.append(
            GateLabel(
                index=idx,
                finding_id=fid,
                axes=axes,
                overall=overall,
                note=str(item.get("note", ""))[:300],
                score=score_from_axes(axes),
            )
        )
    return out


async def run_adversarial_gate(
    findings: list[Any],
    llm_executor: Any,
    *,
    top_n: int = _DEFAULT_TOP_N,
    scan_id: str = "",
) -> dict[str, Any]:
    """Annotate top-severity findings in place with gate labels (advisory).

    Writes ``adversarial_score`` (deterministic axis mean) and ``advisory_gate``
    (axes/overall/note) onto the finding dicts — both keys survive into the
    persisted Finding row and the report. Fail-open: any LLM/parse error yields
    a summary with ``error`` and leaves findings untouched.
    """
    summary: dict[str, Any] = {"reviewed": 0, "labeled": 0, "scored": 0}
    if not isinstance(findings, list) or not findings or llm_executor is None:
        return summary
    selected = select_top_by_severity(findings, min(int(top_n), _MAX_PROMPT_FINDINGS))
    if not selected:
        return summary
    system, user = build_gate_prompt(findings)
    try:
        from src.llm.json_extract import extract_json_object

        raw = await llm_executor(system, user)
        text = raw.get("content") if isinstance(raw, dict) else str(raw or "")
        data = extract_json_object(text or "")
        if not isinstance(data, dict):
            summary["parse"] = "failed"
            return summary
        labels = parse_gate_response(data, findings)
        for lab in labels:
            f = findings[lab.index]
            if not isinstance(f, dict):
                continue
            f["adversarial_score"] = lab.score
            f["advisory_gate"] = {"axes": lab.axes, "overall": lab.overall, "note": lab.note}
            summary["labeled"] += 1
            summary["scored"] += 1
        summary["reviewed"] = len(labels)
        logger.info(
            "advisory_gate_completed",
            extra={
                "event": "advisory_gate_completed",
                "scan_id": scan_id,
                "reviewed": summary["reviewed"],
                "labeled": summary["labeled"],
            },
        )
    except Exception as exc:  # noqa: BLE001 — advisory, never breaks the phase
        logger.warning(
            "advisory_gate_failed",
            extra={
                "event": "advisory_gate_failed",
                "scan_id": scan_id,
                "error": str(exc)[:200],
            },
        )
        summary["error"] = str(exc)[:200]
    return summary
