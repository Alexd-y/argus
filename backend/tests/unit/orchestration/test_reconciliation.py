"""S5 — dual-stream finding reconciliation unit tests (offline)."""

from __future__ import annotations

from src.orchestration.reconciliation import (
    ReportStatus,
    Stream,
    reconcile,
    split_report_buckets,
    to_exploitation_queue,
)
from src.pipeline.contracts.finding_dto import EvidenceTier

# SAST line (e.g. Trivy S1 supply-chain / a code scanner).
_SAST = [
    {"category": "sqli", "location": "https://x.test/login", "confidence": 0.6,
     "evidence_tier": int(EvidenceTier.SUSPECTED), "source_tool": "codeql", "title": "SQLi in login"},
    {"category": "supply_chain", "location": "requirements.txt:requests",
     "evidence_tier": int(EvidenceTier.SUSPECTED), "source_tool": "trivy", "title": "CVE-2021-1 requests"},
]
# DAST / recon line (vuln_analysis / exploitation output).
_DAST = [
    {"category": "sqli", "location": "https://x.test/login?next=1", "confidence": 0.8,
     "exploit_demonstrated": True, "evidence_tier": int(EvidenceTier.EXPLOITED),
     "source_tool": "sqlmap", "title": "SQLi confirmed"},
    {"category": "xss", "location": "https://x.test/search", "confidence": 0.5,
     "source_tool": "dalfox", "title": "Reflected XSS"},
]


def test_dual_stream_candidate_ranks_first():
    out = reconcile(_SAST, _DAST)
    # The SQLi appears in BOTH streams (same category+host+path, query stripped).
    sqli = [c for c in out if c.category == "sqli"]
    assert len(sqli) == 1  # deduped across streams
    assert sqli[0].dual_stream is True
    assert Stream.SAST in sqli[0].streams and Stream.DAST in sqli[0].streams
    # It ranks first (dual-stream boost + exploited tier).
    assert out[0].category == "sqli"


def test_unique_single_stream_findings_preserved():
    out = reconcile(_SAST, _DAST)
    cats = {c.category for c in out}
    # supply_chain (SAST only) and xss (DAST only) must survive dedup.
    assert "supply_chain" in cats
    assert "xss" in cats
    # Total unique candidates: sqli(merged) + supply_chain + xss = 3.
    assert len(out) == 3


def test_no_exploit_no_report_marks_not_confirmed():
    out = reconcile(_SAST, _DAST)
    by_cat = {c.category: c for c in out}
    # SQLi has a PoC (exploit_demonstrated / EXPLOITED) -> CONFIRMED.
    assert by_cat["sqli"].report_status is ReportStatus.CONFIRMED
    # XSS has no PoC -> NOT CONFIRMED.
    assert by_cat["xss"].report_status is ReportStatus.NOT_CONFIRMED
    # supply_chain (SUSPECTED, no PoC) -> NOT CONFIRMED.
    assert by_cat["supply_chain"].report_status is ReportStatus.NOT_CONFIRMED


def test_split_report_buckets():
    out = reconcile(_SAST, _DAST)
    confirmed, not_confirmed = split_report_buckets(out)
    assert {c.category for c in confirmed} == {"sqli"}
    assert {c.category for c in not_confirmed} == {"xss", "supply_chain"}


def test_dual_stream_boost_wins_at_comparable_confidence():
    # Dual-stream boost (+0.25) lifts a slightly-lower-confidence candidate above
    # a single-stream one of comparable confidence (acceptance: "found by both
    # ranks above single"). A much-higher-confidence single finding can still
    # legitimately outrank a weak dual one — priority is a continuous score.
    sast = [{"category": "idor", "location": "https://x/u/1", "confidence": 0.5}]
    dast = [
        {"category": "idor", "location": "https://x/u/1", "confidence": 0.5},   # dual -> 0.75
        {"category": "ssrf", "location": "https://x/fetch", "confidence": 0.6},  # single -> 0.60
    ]
    out = reconcile(sast, dast)
    assert out[0].category == "idor"
    assert out[0].dual_stream is True


def test_reconcile_fail_soft_on_garbage():
    assert reconcile([], []) == []
    out = reconcile([None, 42, {"category": "xss", "location": "https://x/a"}], [])  # type: ignore[list-item]
    assert len(out) == 1


def test_to_exploitation_queue_priority_order():
    out = reconcile(_SAST, _DAST)
    queue = to_exploitation_queue(out, target="https://x.test", scan_id="scan-1")
    assert queue.target == "https://x.test"
    assert len(queue.hypotheses) >= 1
    # First hypothesis is the dual-stream SQLi, tagged accordingly.
    assert "dual_stream" in queue.hypotheses[0].tags
    assert queue.hypotheses[0].source_phase == "reconciliation"


def test_flag_default_on():
    from src.core.config import settings

    assert settings.reconciliation_enabled is True
