"""Per-finding visibility projection (Ragnarøk §3) in classify_for_tier.

Midgard → 1 teaser full, rest Locked (paid detail stripped).
Asgard  → critical/high full, medium/low/info short (fix/proof stripped, short desc kept).
Valhalla→ every finding full, nothing stripped.
"""

from __future__ import annotations

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.tier_classifier import (
    VISIBILITY_FULL,
    VISIBILITY_LOCKED,
    VISIBILITY_SHORT,
    classify_for_tier,
)
from src.reports.report_bundle import ReportTier


def _f(fid: str, severity: str, title: str) -> Finding:
    return Finding(
        finding_id=fid,
        severity=severity,
        title=title,
        description=(
            "A long paid description that explains the weakness in detail. " * 8
        ).strip(),
        cwe="CWE-16",
        cvss=5.0,
        proof_of_concept={"reproducer": "curl https://x.test/secret"},
        reproducible_steps="1. step one\n2. step two",
        verification_command="curl -s https://x.test",
    )


def _data() -> ReportData:
    findings = [
        _f("id-crit", "critical", "Critical SQL injection"),
        _f("id-high", "high", "High missing CSP header"),
        _f("id-med", "medium", "Medium verbose error page"),
        _f("id-low", "low", "Low cookie without SameSite"),
        _f("id-info", "info", "Info server banner"),
    ]
    return ReportData(
        report_id="r1",
        target="https://x.test",
        summary=ReportSummary(critical=1, high=1, medium=1, low=1, info=1),
        findings=findings,
        technologies=[],
    )


def test_midgard_one_full_teaser_rest_locked() -> None:
    out = classify_for_tier(_data(), ReportTier.MIDGARD)
    vis = out.finding_visibility or {}
    full = [fid for fid, v in vis.items() if v == VISIBILITY_FULL]
    locked = [fid for fid, v in vis.items() if v == VISIBILITY_LOCKED]
    assert len(full) == 1, vis
    assert len(locked) == 4
    assert VISIBILITY_SHORT not in vis.values()
    # Locked findings are stripped of all paid detail in the bytes themselves.
    by_id = {f.finding_id: f for f in out.findings}
    for fid in locked:
        f = by_id[fid]
        assert (f.description or "") == ""
        assert f.proof_of_concept is None
        assert not (f.reproducible_steps or [])
        assert not (f.verification_command or "")
        # but the header essentials survive
        assert f.title and f.severity
    # The teaser keeps its full description + proof.
    teaser = by_id[full[0]]
    assert len(teaser.description or "") > 50
    assert teaser.proof_of_concept is not None


def test_asgard_crit_high_full_rest_short() -> None:
    out = classify_for_tier(_data(), ReportTier.ASGARD)
    vis = out.finding_visibility or {}
    assert vis["id-crit"] == VISIBILITY_FULL
    assert vis["id-high"] == VISIBILITY_FULL
    assert vis["id-med"] == VISIBILITY_SHORT
    assert vis["id-low"] == VISIBILITY_SHORT
    assert vis["id-info"] == VISIBILITY_SHORT
    by_id = {f.finding_id: f for f in out.findings}
    # short findings: description kept (truncated), but no fix/proof detail.
    for fid in ("id-med", "id-low", "id-info"):
        f = by_id[fid]
        assert (f.description or "")  # kept
        assert len(f.description or "") <= 260
        assert f.proof_of_concept is None
        assert not (f.reproducible_steps or [])
    # crit/high keep full proof.
    assert by_id["id-crit"].proof_of_concept is not None


def test_valhalla_all_full_nothing_stripped() -> None:
    out = classify_for_tier(_data(), ReportTier.VALHALLA)
    vis = out.finding_visibility or {}
    assert set(vis.values()) == {VISIBILITY_FULL}
    for f in out.findings:
        assert f.proof_of_concept is not None
        assert f.reproducible_steps
