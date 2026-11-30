"""S5 reconciliation extensions: N-way scanner agreement + queue enrichment.

Spec §A3/§A7/Part IV: reconcile Nuclei/ZAP/Dastardly streams by {class, endpoint};
priority rises where two streams agree — including two *DAST* scanners (the shipped
engine only boosted SAST∩DAST). enrich_exploitation_queue wires reconcile() into the
exploitation queue (flag-gated at the call site).
"""
from __future__ import annotations

from src.core import config as core_config
from src.orchestration.exploitation_queue import ExploitationQueue
from src.orchestration.reconciliation import enrich_exploitation_queue, reconcile


def test_live_wiring_flag_defaults_on() -> None:
    # Operator decision (2026-11-30): live reconcile→exploitation wiring is ON by
    # default. The legacy single-stream path remains reachable by setting the flag
    # false; this only flips which path the default deployment takes.
    assert core_config.Settings.model_fields["reconciliation_exploitation_wiring_enabled"].default is True


def test_two_distinct_sources_same_class_endpoint_raise_priority() -> None:
    agreeing = [
        {"category": "xss", "location": "https://t.example/search", "source_tool": "nuclei", "confidence": 0.5},
        {"category": "xss", "location": "https://t.example/search", "source_tool": "zap_full_scan", "confidence": 0.5},
    ]
    single = [{"category": "sqli", "location": "https://t.example/login", "source_tool": "nuclei", "confidence": 0.5}]
    candidates = reconcile([], agreeing + single)
    by_cat = {c.category: c for c in candidates}
    assert len(set(by_cat["xss"].sources)) == 2  # nuclei + zap collapsed to one candidate
    # Two agreeing DAST scanners outrank a lone single-source candidate of equal base.
    assert by_cat["xss"].priority > by_cat["sqli"].priority


def test_single_source_gets_no_agreement_boost() -> None:
    one = reconcile([], [{"category": "xss", "location": "https://t/x", "source_tool": "nuclei", "confidence": 0.5}])
    assert one[0].priority == 0.5  # base only, no boost


def test_enrich_queue_merges_reconciled_agreed_findings() -> None:
    queue = ExploitationQueue(target="https://t.example", scan_id="s1", hypotheses=[])
    findings = [
        {"category": "xss", "location": "https://t.example/search", "source_tool": "nuclei", "confidence": 0.6},
        {"category": "xss", "location": "https://t.example/search", "source_tool": "dastardly", "confidence": 0.6},
        {"category": "sqli", "location": "https://t.example/login", "source_tool": "nuclei", "confidence": 0.6},
    ]
    merged = enrich_exploitation_queue(
        queue, findings=findings, sast_findings=[], target="https://t.example", scan_id="s1"
    )
    assert merged >= 1
    # The agreed xss and the sqli both reach the queue (deduped by {class,endpoint}).
    assert len(queue.hypotheses) >= 2


def test_enrich_queue_is_fail_soft_on_garbage() -> None:
    queue = ExploitationQueue(target="t", scan_id="s1", hypotheses=[])
    # Non-dict rows must not crash; reconcile skips them.
    merged = enrich_exploitation_queue(
        queue, findings=[None, "nope", 42], sast_findings=None, target="t", scan_id="s1"
    )
    assert merged == 0
