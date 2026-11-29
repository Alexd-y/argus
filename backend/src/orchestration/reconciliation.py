"""Dual-stream finding reconciliation — S5 (Top-10 security integration).

Merge + dedup candidates from the **SAST line** (Trivy supply-chain / code
scanners, S1) and the **DAST/recon line** (vuln_analysis + exploitation) into a
single prioritized exploitation queue.

# clean-room reimpl, concept from KeygraphHQ/shannon (AGPL), no code copied

Two invariants:
  * **Dual-stream boost** — a candidate seen in BOTH code (SAST) and runtime
    (DAST) is more likely real, so it ranks above a single-stream candidate.
  * **No exploit, no report** — a candidate without a reproducible PoC
    (no CONFIRMED/EXPLOITED artifact) is capped at ``needs_validation`` and
    marked NOT CONFIRMED for the paid (Asgard/Valhalla) report.

Pure logic (no DB/LLM/network) so it is fully unit-testable. Gated by
``settings.reconciliation_enabled``; flag off -> callers keep the direct
vuln_analysis -> exploitation path unchanged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from src.pipeline.contracts.finding_dto import EvidenceTier


class Stream(StrEnum):
    SAST = "sast"
    DAST = "dast"


class ReportStatus(StrEnum):
    CONFIRMED = "confirmed"
    NOT_CONFIRMED = "not_confirmed"  # -> needs_validation; excluded from "proven" sets


_CONFIRMED_TIERS = {int(EvidenceTier.CONFIRMED), int(EvidenceTier.EXPLOITED)}
# Boost applied to the exploitation priority when a candidate appears in both streams.
_DUAL_STREAM_BOOST = 0.25
# §A3/§A7: per-extra-distinct-source boost — N-way scanner agreement (e.g.
# Nuclei + ZAP + Dastardly flag the same {class, endpoint}) raises priority even
# within a single stream, where the SAST∩DAST dual-stream boost does not apply.
_MULTI_SOURCE_BOOST = 0.15
_MAX_AGREEMENT_SOURCES = 3


def _norm_location(raw: str) -> str:
    """Canonicalise a location for dedup: drop scheme + querystring, lowercase host."""
    s = (raw or "").strip()
    if not s:
        return ""
    s = re.sub(r"^[a-z]+://", "", s, flags=re.IGNORECASE)  # drop scheme
    s = s.split("?", 1)[0].split("#", 1)[0]  # drop query/fragment
    return s.rstrip("/").lower()


def _norm_category(raw: str) -> str:
    return (raw or "other").strip().lower()


@dataclass
class ReconciledCandidate:
    category: str
    location: str
    title: str = ""
    confidence: float = 0.5
    evidence_tier: int | None = None
    has_poc: bool = False
    streams: set[str] = field(default_factory=set)
    sources: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def dual_stream(self) -> bool:
        return Stream.SAST in self.streams and Stream.DAST in self.streams

    @property
    def priority(self) -> float:
        base = float(self.confidence or 0.0)
        tier = (self.evidence_tier or 0) / 4.0
        boost = _DUAL_STREAM_BOOST if self.dual_stream else 0.0
        # N-way agreement: each distinct source tool beyond the first adds a
        # capped boost, so two scanners agreeing outrank a lone single-source hit.
        extra_sources = max(0, len(set(self.sources)) - 1)
        agreement = min(extra_sources, _MAX_AGREEMENT_SOURCES) * _MULTI_SOURCE_BOOST
        return round(min(base + tier * 0.5 + boost + agreement, 2.0), 4)

    @property
    def report_status(self) -> ReportStatus:
        """No-exploit-no-report: only a reproducible PoC may be CONFIRMED."""
        if self.has_poc or (self.evidence_tier in _CONFIRMED_TIERS):
            return ReportStatus.CONFIRMED
        return ReportStatus.NOT_CONFIRMED

    def dedup_key(self) -> tuple[str, str]:
        return (_norm_category(self.category), _norm_location(self.location))


def _candidate_from_row(row: dict[str, Any], stream: Stream) -> ReconciledCandidate | None:
    category = _norm_category(
        str(row.get("category") or row.get("trivy_class") or row.get("vuln_type")
            or row.get("finding_type") or row.get("type") or "other")
    )
    location = str(
        row.get("location") or row.get("value") or row.get("url")
        or row.get("endpoint") or (row.get("data") or {}).get("target") or ""
    )
    if not location:
        location = category  # degenerate but keeps the row (never silently dropped)
    tier = row.get("evidence_tier")
    tier_int = int(tier) if isinstance(tier, (int, float)) else None
    has_poc = bool(
        row.get("exploit_demonstrated")
        or row.get("proof_of_concept")
        or row.get("has_poc")
        or (tier_int in _CONFIRMED_TIERS)
    )
    confidence = row.get("confidence")
    conf_f = float(confidence) if isinstance(confidence, (int, float)) else 0.5
    source_tool = str(row.get("source_tool") or row.get("source") or stream.value)
    return ReconciledCandidate(
        category=category,
        location=location,
        title=str(row.get("title") or row.get("value") or category)[:300],
        confidence=max(0.0, min(conf_f, 1.0)),
        evidence_tier=tier_int,
        has_poc=has_poc,
        streams={stream},
        sources=[source_tool],
        data={k: v for k, v in row.items() if k != "data"} | (row.get("data") or {}),
    )


def _merge_into(existing: ReconciledCandidate, incoming: ReconciledCandidate) -> None:
    existing.streams |= incoming.streams
    for s in incoming.sources:
        if s not in existing.sources:
            existing.sources.append(s)
    # Keep the strongest signal from either stream.
    existing.confidence = max(existing.confidence, incoming.confidence)
    existing.has_poc = existing.has_poc or incoming.has_poc
    if incoming.evidence_tier is not None:
        existing.evidence_tier = max(existing.evidence_tier or 0, incoming.evidence_tier)
    if not existing.title and incoming.title:
        existing.title = incoming.title


def reconcile(
    sast_findings: list[dict[str, Any]],
    dast_findings: list[dict[str, Any]],
) -> list[ReconciledCandidate]:
    """Merge + dedup both streams into a priority-sorted candidate list.

    Deterministic: ties broken by (category, location). A candidate seen in both
    streams gets the dual-stream boost and ranks above single-stream candidates.
    Unique single-stream candidates are never dropped.
    """
    merged: dict[tuple[str, str], ReconciledCandidate] = {}

    def _ingest(rows: list[dict[str, Any]], stream: Stream) -> None:
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            cand = _candidate_from_row(row, stream)
            if cand is None:
                continue
            key = cand.dedup_key()
            if key in merged:
                _merge_into(merged[key], cand)
            else:
                merged[key] = cand

    _ingest(sast_findings, Stream.SAST)
    _ingest(dast_findings, Stream.DAST)

    return sorted(
        merged.values(),
        key=lambda c: (-c.priority, c.category, c.location),
    )


def to_exploitation_queue(
    candidates: list[ReconciledCandidate],
    *,
    target: str,
    scan_id: str,
    max_items: int = 512,
):
    """Build an :class:`ExploitationQueue` from reconciled candidates (priority order).

    Imported lazily so the pure reconciliation logic has no heavy dependency.
    """
    from src.orchestration.exploitation_queue import (
        ExploitationQueue,
        ExploitHypothesis,
        derive_finding_category,
    )

    hypotheses: list[ExploitHypothesis] = []
    for cand in candidates[:max_items]:
        category = derive_finding_category({"category": cand.category, "type": cand.category})
        tags = ["dual_stream"] if cand.dual_stream else [cand.report_status.value]
        try:
            hypotheses.append(
                ExploitHypothesis(
                    vuln_type=category,
                    location=cand.location[:2048] or cand.category,
                    evidence=cand.title[:4096],
                    confidence=min(cand.confidence, 1.0),
                    evidence_tier=(
                        EvidenceTier(cand.evidence_tier) if cand.evidence_tier else None
                    ),
                    source_phase="reconciliation",
                    tags=tags,
                )
            )
        except Exception:
            # Fail-soft: a malformed candidate is skipped, never crashes the phase.
            continue

    return ExploitationQueue(target=target or "unknown", scan_id=scan_id, hypotheses=hypotheses)


def enrich_exploitation_queue(
    exploitation_queue: Any,
    *,
    findings: list[Any] | None,
    sast_findings: list[Any] | None,
    target: str,
    scan_id: str,
) -> int:
    """Reconcile DAST *findings* (+ optional *sast_findings*) and merge the
    deduped, priority-ordered candidates into *exploitation_queue*.

    Returns the number of hypotheses added. Fail-soft — :func:`reconcile` skips
    non-dict rows, so garbage input yields 0 merges and never raises. Called
    behind a feature flag at the exploitation dispatch site; the engine itself
    is pure (no DB/LLM/network).
    """
    candidates = reconcile(list(sast_findings or []), list(findings or []))
    recon_queue = to_exploitation_queue(
        candidates, target=target or "unknown", scan_id=scan_id or ""
    )
    return exploitation_queue.extend_from_queues([recon_queue])


def split_report_buckets(
    candidates: list[ReconciledCandidate],
) -> tuple[list[ReconciledCandidate], list[ReconciledCandidate]]:
    """Partition into (confirmed, not_confirmed) per the no-exploit-no-report rule."""
    confirmed = [c for c in candidates if c.report_status is ReportStatus.CONFIRMED]
    not_confirmed = [c for c in candidates if c.report_status is ReportStatus.NOT_CONFIRMED]
    return confirmed, not_confirmed
