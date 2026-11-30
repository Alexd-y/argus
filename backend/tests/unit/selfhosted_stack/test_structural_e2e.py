"""Structural E2E for the self-hosted stack reconciliation → exploitation path.

No HTTP / Docker: feeds finding dicts shaped like normalized Nuclei / ZAP /
Dastardly output through reconcile() → to_exploitation_queue() and asserts:
  * three scanners agreeing on one {class, endpoint} collapse to one candidate
    whose priority (N-way agreement) ranks it first and reaches the queue;
  * a reproducible (CONFIRMED-tier) agreement lands in the "confirmed" bucket
    (no-exploit-no-report / provability gate);
  * a SpiderFoot OSINT row routed through reconcile stays NOT_CONFIRMED
    (passive OSINT is never proof).
"""
from __future__ import annotations

from src.orchestration.reconciliation import (
    reconcile,
    split_report_buckets,
    to_exploitation_queue,
)
from src.pipeline.contracts.finding_dto import EvidenceTier

# One endpoint flagged by three DAST scanners (Nuclei CONFIRMED w/ req+resp, ZAP,
# Dastardly) + an unrelated single-scanner finding.
_DAST_STREAMS = [
    {
        "category": "xss",
        "location": "https://t.example/search",
        "source_tool": "nuclei",
        "confidence": 0.7,
        "evidence_tier": int(EvidenceTier.CONFIRMED),
        "proof_of_concept": {"request": "GET /search", "response": "200 reflected"},
    },
    {"category": "xss", "location": "https://t.example/search?q=1", "source_tool": "zap_full_scan", "confidence": 0.5},
    {"category": "xss", "location": "https://t.example/search#frag", "source_tool": "dastardly", "confidence": 0.5},
    {"category": "sqli", "location": "https://t.example/login", "source_tool": "nuclei", "confidence": 0.6},
]


def test_three_agreeing_scanners_produce_top_priority_candidate() -> None:
    candidates = reconcile([], _DAST_STREAMS)
    top = candidates[0]
    assert top.category == "xss"
    # nuclei + zap + dastardly collapsed to a single {class, endpoint} candidate.
    assert len(set(top.sources)) == 3
    # The agreed candidate outranks the lone sqli finding.
    sqli = next(c for c in candidates if c.category == "sqli")
    assert top.priority > sqli.priority


def test_agreed_finding_reaches_exploitation_queue() -> None:
    candidates = reconcile([], _DAST_STREAMS)
    queue = to_exploitation_queue(candidates, target="https://t.example", scan_id="s1")
    assert queue.hypotheses
    assert queue.hypotheses[0].location.startswith("https://t.example/search")


def test_confirmed_agreement_lands_in_confirmed_bucket() -> None:
    candidates = reconcile([], _DAST_STREAMS)
    confirmed, not_confirmed = split_report_buckets(candidates)
    assert any(c.category == "xss" for c in confirmed)  # CONFIRMED tier + PoC
    assert any(c.category == "sqli" for c in not_confirmed)  # no proof → needs_validation


def test_spiderfoot_osint_row_stays_not_confirmed() -> None:
    # Passive OSINT (SUSPECTED) must never be promoted to CONFIRMED by reconcile.
    rows = [
        {"category": "secret_leak", "location": "leak://darknet", "source_tool": "spiderfoot",
         "confidence": 0.4, "evidence_tier": int(EvidenceTier.SUSPECTED)}
    ]
    candidates = reconcile([], rows)
    confirmed, not_confirmed = split_report_buckets(candidates)
    assert not confirmed
    assert len(not_confirmed) == 1
