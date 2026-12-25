"""§12.5 independent evidence binding — non-LLM, deterministic (plan 2026-12-22).

Links findings to their raw tool-run artifacts (tool output, request/response,
OAST hits) persisted in the ``evidence`` table. The planning functions are pure
and deterministic; :func:`materialize_evidence_bindings` is idempotent (UUID5
ids via :func:`src.reports.evidence_materializer.build_evidence_id`) and
commits its own inserts. Findings without bound evidence receive a *label*
(``evidence_missing``) — they are never dropped (§12.5; complements the §6.1
evidence-drop fix at report time).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import String, cast, select

from src.db.models import Evidence as EvidenceModel
from src.db.models import Finding as FindingModel
from src.db.models import ToolRun as ToolRunModel
from src.reports.evidence_materializer import build_evidence_id

logger = logging.getLogger(__name__)

#: Synthetic object key for tool runs whose output was never uploaded to MinIO
#: (``output_raw`` lives in the DB row; the key stays deterministic + traceable).
_INLINE_KEY_PREFIX = "toolrun-inline://"


@dataclass(frozen=True)
class BindingPlan:
    """One planned finding ↔ tool_run binding (idempotent upsert unit)."""

    finding_id: str
    tool_run_id: str
    object_key: str
    tool_name: str


# ---------------------------------------------------------------------------
# Pure planning (no IO)
# ---------------------------------------------------------------------------


def _attr(obj: Any, name: str) -> Any:
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _finding_id(finding: Any) -> str:
    return str(_attr(finding, "id") or _attr(finding, "finding_id") or "")


def _evidence_refs(finding: Any) -> list[str]:
    raw = _attr(finding, "evidence_refs")
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(x) for x in raw if str(x or "").strip()]


def _run_key(run: Any) -> str:
    key = _attr(run, "output_object_key")
    if key:
        return str(key)
    return f"{_INLINE_KEY_PREFIX}{_attr(run, 'id')}"


def plan_bindings(findings: list[Any], tool_runs: list[Any]) -> list[BindingPlan]:
    """Resolve each finding's ``evidence_refs`` against tool-run ids.

    A ref that names a tool run binds that run's raw output artifact to the
    finding. Refs that are content hashes or Evidence ids resolve to nothing
    here — they are handled by their own producers, never guessed.
    """
    runs = {str(_attr(r, "id")): r for r in tool_runs if _attr(r, "id")}
    out: list[BindingPlan] = []
    for finding in findings:
        fid = _finding_id(finding)
        if not fid:
            continue
        for ref in _evidence_refs(finding):
            run = runs.get(ref)
            if run is None:
                continue
            out.append(
                BindingPlan(
                    finding_id=fid,
                    tool_run_id=ref,
                    object_key=_run_key(run),
                    tool_name=str(_attr(run, "tool_name") or ""),
                )
            )
    return out


def evidence_gap_labels(findings: list[Any], bound_counts: dict[str, int]) -> list[dict[str, Any]]:
    """Per-finding binding labels (§12.5: label, never delete)."""
    labels: list[dict[str, Any]] = []
    for finding in findings:
        fid = _finding_id(finding)
        if not fid:
            continue
        n = int(bound_counts.get(fid, 0))
        labels.append(
            {
                "finding_id": fid,
                "bound": n > 0,
                "n_bound": n,
                "label": "evidence_bound" if n > 0 else "evidence_missing",
            }
        )
    return labels


# ---------------------------------------------------------------------------
# DB materialization (idempotent; caller wraps fail-open)
# ---------------------------------------------------------------------------


async def materialize_evidence_bindings(
    session: Any, tenant_id: str, scan_id: str
) -> dict[str, Any]:
    """Create missing ``Evidence`` rows binding findings to their tool runs.

    Idempotent: existing ``(finding_id, tool_run_id)`` pairs are skipped and
    row ids are deterministic UUID5, so re-running (report regeneration,
    phase retry) never duplicates. Commits its own inserts; returns a summary
    with per-finding labels for report wiring.
    """
    f_res = await session.execute(
        select(FindingModel).where(
            cast(FindingModel.scan_id, String) == scan_id,
            cast(FindingModel.tenant_id, String) == tenant_id,
        )
    )
    findings = list(f_res.scalars().all())
    t_res = await session.execute(
        select(ToolRunModel).where(
            cast(ToolRunModel.scan_id, String) == scan_id,
            cast(ToolRunModel.tenant_id, String) == tenant_id,
        )
    )
    tool_runs = list(t_res.scalars().all())
    e_res = await session.execute(
        select(EvidenceModel).where(
            cast(EvidenceModel.scan_id, String) == scan_id,
            cast(EvidenceModel.tenant_id, String) == tenant_id,
        )
    )
    evidences = list(e_res.scalars().all())

    existing_pairs = {
        (e.finding_id, e.tool_run_id) for e in evidences if e.finding_id and e.tool_run_id
    }
    plan = plan_bindings(findings, tool_runs)
    created_rows: list[BindingPlan] = []
    for b in plan:
        if (b.finding_id, b.tool_run_id) in existing_pairs:
            continue
        session.add(
            EvidenceModel(
                id=build_evidence_id(scan_id, b.finding_id, b.object_key),
                tenant_id=tenant_id,
                scan_id=scan_id,
                finding_id=b.finding_id,
                object_key=b.object_key,
                content_type="text/plain",
                description=f"auto-bound (§12.5) from tool_run {b.tool_run_id}",
                kind="raw_output",
                tool_run_id=b.tool_run_id,
                tool_name=b.tool_name or None,
            )
        )
        existing_pairs.add((b.finding_id, b.tool_run_id))
        created_rows.append(b)
    if created_rows:
        await session.commit()

    counts: dict[str, int] = {}
    for e in evidences:
        if e.finding_id:
            counts[e.finding_id] = counts.get(e.finding_id, 0) + 1
    for b in created_rows:
        counts[b.finding_id] = counts.get(b.finding_id, 0) + 1

    labels = evidence_gap_labels(findings, counts)
    summary: dict[str, Any] = {
        "planned": len(plan),
        "created": len(created_rows),
        "findings_total": len(findings),
        "findings_without_evidence": sum(1 for lb in labels if not lb["bound"]),
        "labels": labels,
    }
    logger.info(
        "evidence_bindings_materialized",
        extra={
            "event": "evidence_bindings_materialized",
            "scan_id": scan_id,
            "planned": summary["planned"],
            # LogRecord already owns ``created`` (record timestamp); passing it
            # through extra= raises KeyError "Attempt to overwrite 'created' in
            # LogRecord" from stdlib logging's makeRecord.
            "created_count": summary["created"],
            "findings_total": summary["findings_total"],
            "findings_without_evidence": summary["findings_without_evidence"],
        },
    )
    return summary
