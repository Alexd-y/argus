"""§9.4 (plan 2026-12-22): attack-chain report sections — «отчёт = цепочка + доказательства».

Converts persisted ``chain_steps`` rows (migration 089, written by
:mod:`src.orchestration.chain_builder`) into report-ready sections:

* step narrative — как мы вошли, куда дошли, что взяли;
* ATT&CK heat-map — techniques projected onto the correlator's kill-chain
  vocabulary (:data:`src.findings.correlator._KILL_CHAIN_ORDER`); techniques
  outside that vocabulary are listed for information only;
* per-phase coverage view — which phases produced evidenced steps;
* step-by-step remediation — PREMIUM (asgard/valhalla) only.

Pure and fail-open: a scan without chains yields an empty list, never an error.
"""

from __future__ import annotations

import logging
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models import ChainStep
from src.findings.correlator import _KILL_CHAIN_ORDER

logger = logging.getLogger(__name__)

#: Report tiers that receive step-by-step remediation (§9.4 premium).
PREMIUM_TIERS: frozenset[str] = frozenset({"asgard", "valhalla"})

#: Stage-index → human label for the heat-map (mirrors correlator comments).
_STAGE_LABELS: dict[int, str] = {
    0: "reconnaissance",
    1: "initial_access",
    2: "execution",
    3: "persistence",
    4: "privilege_escalation",
    5: "credential_access",
    6: "discovery_lateral",
    7: "collection_exfiltration",
    8: "impact",
}

_EXCERPT_CHARS = 400
_EVIDENCE_NOTE_CHARS = 120


# ---------------------------------------------------------------------------
# Report models
# ---------------------------------------------------------------------------


class ChainStepReportRow(BaseModel):
    """One persisted chain step, report-ready."""

    step_id: str = ""
    phase: str = ""
    depth: int = 0
    tool: str = ""
    hypothesis: str = ""
    expected_evidence: str = ""
    mitre_technique: str | None = None
    status: str = ""
    output_excerpt: str = ""
    skip_reason: str | None = None
    error: str | None = None
    duration_ms: int | None = None


class ChainReportSection(BaseModel):
    """One attack chain as the report presents it (§9.4)."""

    chain_id: str
    template_id: str | None = None
    budget_max_steps: int | None = None
    summary: str = ""
    steps: list[ChainStepReportRow] = Field(default_factory=list)
    attck_heatmap: dict[str, int] = Field(default_factory=dict)
    attck_other_techniques: list[str] = Field(default_factory=list)
    phases_covered: dict[str, int] = Field(default_factory=dict)
    remediation: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Section building (pure)
# ---------------------------------------------------------------------------


def build_chain_sections(rows: list[ChainStep]) -> list[ChainReportSection]:
    """Group persisted :class:`ChainStep` rows by ``chain_id`` into sections."""
    by_chain: dict[str, list[ChainStep]] = {}
    for row in rows:
        by_chain.setdefault(str(row.chain_id), []).append(row)
    sections: list[ChainReportSection] = []
    for chain_id in sorted(by_chain):
        chain_rows = sorted(by_chain[chain_id], key=lambda r: (int(r.depth or 0), str(r.id)))
        steps: list[ChainStepReportRow] = []
        heatmap: dict[str, int] = {}
        other: list[str] = []
        phases: dict[str, int] = {}
        for row in chain_rows:
            step_json = dict(row.step or {})
            duration = step_json.get("duration_ms")
            steps.append(
                ChainStepReportRow(
                    step_id=str(step_json.get("step_id") or row.id or ""),
                    phase=row.phase or "",
                    depth=int(row.depth or 0),
                    tool=str(step_json.get("tool") or ""),
                    hypothesis=str(step_json.get("hypothesis") or ""),
                    expected_evidence=str(step_json.get("expected_evidence") or ""),
                    mitre_technique=row.mitre_technique,
                    status=row.status or "",
                    output_excerpt=str(step_json.get("output_excerpt") or "")[:_EXCERPT_CHARS],
                    skip_reason=(
                        str(step_json["skip_reason"]) if step_json.get("skip_reason") else None
                    ),
                    error=row.error,
                    duration_ms=duration if isinstance(duration, int) else None,
                )
            )
            tech = row.mitre_technique
            if tech:
                stage = _KILL_CHAIN_ORDER.get(tech)
                if stage is None:
                    if tech not in other:
                        other.append(tech)
                else:
                    label = _STAGE_LABELS.get(int(stage), f"stage_{stage}")
                    heatmap[label] = heatmap.get(label, 0) + 1
            if row.status == "done":
                phase = row.phase or "unknown"
                phases[phase] = phases.get(phase, 0) + 1
        done = sum(1 for s in steps if s.status == "done")
        failed = sum(1 for s in steps if s.status == "failed")
        skipped = sum(1 for s in steps if s.status == "skipped")
        summary = f"{chain_id}: {done}/{len(steps)} steps done"
        if failed:
            summary += f", {failed} failed"
        if skipped:
            summary += f", {skipped} skipped"
        if heatmap:
            summary += f"; ATT&CK stages hit: {len(heatmap)}"
        sections.append(
            ChainReportSection(
                chain_id=chain_id,
                template_id=chain_rows[0].template_id,
                budget_max_steps=_template_budget(chain_id),
                summary=summary,
                steps=steps,
                attck_heatmap=dict(sorted(heatmap.items())),
                attck_other_techniques=sorted(other),
                phases_covered=dict(sorted(phases.items())),
                remediation=_remediation_lines(steps),
            )
        )
    return sections


def _template_budget(chain_id: str) -> int | None:
    """Best-effort budget lookup from the signed template registry (fail-open)."""
    try:
        from src.orchestration.chain_templates import get_signed_chain_registry

        registry = get_signed_chain_registry()
        template = registry.get(chain_id) if registry is not None else None
        return int(template.budget_max_steps) if template is not None else None
    except Exception:  # noqa: BLE001 — budget is advisory metadata
        return None


def _remediation_lines(steps: list[ChainStepReportRow]) -> list[str]:
    """Step-by-step remediation grounded in evidenced chain steps (§9.4 premium)."""
    lines: list[str] = []
    for s in steps:
        if s.status != "done":
            continue
        tech = f", {s.mitre_technique}" if s.mitre_technique else ""
        evidence = s.output_excerpt.strip()
        note = f" — evidence: {evidence[:_EVIDENCE_NOTE_CHARS]}" if evidence else ""
        lines.append(
            f"Review containment at {s.phase or 'unknown'}: "
            f"{s.hypothesis or s.step_id} (tool: {s.tool or 'n/a'}{tech}){note}"
        )
    return lines


# ---------------------------------------------------------------------------
# Collection (fail-open) + template-context projection
# ---------------------------------------------------------------------------


async def collect_chain_sections(
    session: AsyncSession, tenant_id: str, scan_id: str
) -> list[ChainReportSection]:
    """Tenant-scoped ``chain_steps`` read → report sections; never raises."""
    try:
        result = await session.execute(
            select(ChainStep)
            .where(ChainStep.scan_id == scan_id, ChainStep.tenant_id == tenant_id)
            .order_by(ChainStep.chain_id, ChainStep.depth, ChainStep.id)
        )
        rows = list(result.scalars().all())
    except Exception as exc:  # noqa: BLE001 — a missing chain never breaks the report
        logger.warning(
            "chain_report_collect_failed",
            extra={
                "event": "chain_report_collect_failed",
                "scan_id": scan_id,
                "error": str(exc),
            },
        )
        return []
    return build_chain_sections(rows)


def chain_sections_for_template_context(
    chains: list[ChainReportSection], tier: str
) -> list[dict[str, Any]]:
    """Jinja-context projection; step-by-step remediation is premium-only (§9.4)."""
    tier_norm = (tier or "").strip().lower()
    out: list[dict[str, Any]] = []
    for chain in chains:
        dumped = chain.model_dump(mode="json")
        if tier_norm not in PREMIUM_TIERS:
            dumped["remediation"] = []
        out.append(dumped)
    return out
