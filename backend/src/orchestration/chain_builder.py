"""Attack-chain builder (§9, plan 2026-12-22).

Plans, executes, persists and resumes kill-chain steps on top of the signed
chain-template catalog (:mod:`src.orchestration.chain_templates`). Templates
are a knowledge base + start, never a constraint: the builder persists one
:class:`~src.db.models.ChainStep` row per step (``chain_id`` groups a tree,
``parent_id`` branches it), executes each step through the single signed tool
plane (:func:`run_signed_tool`), and survives worker restarts — persisted
``planned``/``running`` rows are re-driven by :meth:`ChainBuilder.execute`,
which doubles as the resume path (§9.3).

Tool references that have no catalog YAML yet (chisel, sliver, …) resolve to
``None`` and the step is marked ``skipped`` with ``tool_unavailable`` —
knowledge-base steps never fail the chain (§9.2).

Budget is a signal, not a stop (§9.1): exceeding ``budget.max_steps`` is
logged and surfaced on the summary, never enforced as a hard cut.

Feature-flagged (``ARGUS_CHAIN_BUILDER_ENABLED``, default off): the EXPLOITATION
handler calls :meth:`ChainBuilder.run` only when enabled; every failure path
degrades to a warning so the 8-phase pipeline is never blocked by a chain.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from src.db.models import ChainStep
from src.db.session import async_session_factory, set_session_tenant
from src.orchestration.chain_templates import (
    ChainTemplate,
    get_signed_chain_registry,
)
from src.orchestration.signed_tool_runner import run_signed_tool
from src.pipeline.contracts.tool_job import TargetKind

logger = logging.getLogger(__name__)

#: Signature of the optional LLM combine/modify hook (§9.2). Same shape as the
#: ReAct/ai_prompts callers: ``(system_prompt=…, user_prompt=…, scan_id=…, phase=…)``.
LLMCaller = Callable[..., Awaitable[str]]

_OUTPUT_EXCERPT_CHARS = 2_000
_ERROR_EXCERPT_CHARS = 512
_DEFAULT_TEMPLATE_ID = "external-web"

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", re.I
)
_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_CIDR_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$")


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainStepOutcome:
    """Per-step execution outcome (surfaced to logs and the report)."""

    step_id: str
    status: str  # planned | running | done | failed | skipped
    detail: str = ""
    exit_code: int | None = None
    duration_ms: int | None = None


@dataclass(frozen=True)
class ChainRunSummary:
    """Aggregate outcome of one chain execution."""

    chain_id: str
    template_id: str | None
    planned: int
    done: int
    failed: int
    skipped: int
    budget_signal: bool
    outcomes: tuple[ChainStepOutcome, ...]


# ---------------------------------------------------------------------------
# Target-kind inference
# ---------------------------------------------------------------------------


def _infer_target_kind(target: str) -> TargetKind:
    """Map a target string onto the natural :class:`TargetKind` variant."""
    value = (target or "").strip()
    if value.startswith(("http://", "https://")):
        return TargetKind.URL
    if _CIDR_RE.match(value):
        return TargetKind.CIDR
    if _IP_RE.match(value):
        return TargetKind.IP
    if _DOMAIN_RE.match(value):
        return TargetKind.DOMAIN
    return TargetKind.URL  # build_tool_job defers unmappable targets anyway


def _step_target_kind(kind: object) -> TargetKind | None:
    if isinstance(kind, str):
        for member in TargetKind:
            if kind == member.value:
                return member
    return None


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------


class ChainBuilder:
    """Plans + executes + persists attack chains (§9.1–§9.3).

    One instance per (scan, template) run. ``session_factory`` is injectable
    for tests; production defaults to :data:`async_session_factory` with
    per-session tenant binding (RLS).
    """

    def __init__(
        self,
        *,
        scan_id: str,
        tenant_id: str,
        target: str,
        session_factory: Any | None = None,
        step_timeout: int = 300,
        auto_approve: bool = False,
        llm_caller: LLMCaller | None = None,
    ) -> None:
        self._scan_id = scan_id
        self._tenant_id = tenant_id
        self._target = target
        self._session_factory = session_factory or async_session_factory
        self._step_timeout = max(1, int(step_timeout))
        self._auto_approve = bool(auto_approve)
        self._llm_caller = llm_caller

    # -- planning ------------------------------------------------------------

    async def plan(self, template_id: str | None = None) -> list[ChainStep]:
        """Persist one ``planned`` :class:`ChainStep` row per template step.

        Idempotent: when rows for ``(scan_id, chain_id)`` already exist they
        are returned untouched (restart-resume semantics, §9.3). The optional
        ``llm_caller`` hook lets WRB combine/modify the template (§9.2); any
        failure falls back to the signed template as-is.
        """
        registry = get_signed_chain_registry()
        if registry is None:
            logger.warning(
                "chain_builder_registry_unavailable",
                extra={"event": "chain_builder_registry_unavailable", "scan_id": self._scan_id},
            )
            return []
        template = self._select_template(registry, template_id)
        if template is None:
            return []

        steps = await self._llm_adjust(template)
        if steps is None:
            steps = [
                {
                    "step_id": s.step_id,
                    "phase": s.phase,
                    "depth": s.depth,
                    "hypothesis": s.hypothesis,
                    "tool": s.tool,
                    "expected_evidence": s.expected_evidence,
                    "fallback": s.fallback,
                    "mitre_technique": s.mitre_technique,
                }
                for s in template.steps
            ]

        async with self._session_factory() as session:
            await set_session_tenant(session, self._tenant_id)
            existing = await self._load_rows(session, template.chain_id)
            if existing:
                logger.info(
                    "chain_builder_plan_exists",
                    extra={
                        "event": "chain_builder_plan_exists",
                        "scan_id": self._scan_id,
                        "chain_id": template.chain_id,
                        "steps": len(existing),
                    },
                )
                return existing
            rows = [
                ChainStep(
                    tenant_id=self._tenant_id,
                    scan_id=self._scan_id,
                    chain_id=template.chain_id,
                    parent_id=None,
                    template_id=template.chain_id,
                    phase=str(s.get("phase") or "custom"),
                    depth=int(s.get("depth") or 0),
                    step=dict(s),
                    mitre_technique=(
                        str(s["mitre_technique"]) if s.get("mitre_technique") else None
                    ),
                    status="planned",
                )
                for s in steps
            ]
            session.add_all(rows)
            await session.commit()
            logger.info(
                "chain_builder_planned",
                extra={
                    "event": "chain_builder_planned",
                    "scan_id": self._scan_id,
                    "chain_id": template.chain_id,
                    "steps": len(rows),
                    "budget_max": template.budget_max_steps,
                    "budget_signal": len(rows) > template.budget_max_steps,
                },
            )
            return rows

    # -- execution -------------------------------------------------------------

    async def execute(self, chain_id: str) -> ChainRunSummary:
        """Drive every ``planned``/``running`` row of ``chain_id`` to a terminal state.

        ``running`` rows are re-driven (a worker died mid-step) — this is also
        the resume path after restart (§9.3). Each step resolves its tool
        against the signed template registry; misses become ``skipped`` with
        ``tool_unavailable``. Tool output excerpts persist inside the step
        JSON as the step's evidence (§9.3 ``evidence``); per-step commits keep
        progress crash-safe.
        """
        outcomes: list[ChainStepOutcome] = []
        budget_signal = False
        async with self._session_factory() as session:
            await set_session_tenant(session, self._tenant_id)
            rows = await self._load_rows(session, chain_id)
            if not rows:
                return ChainRunSummary(
                    chain_id=chain_id,
                    template_id=None,
                    planned=0,
                    done=0,
                    failed=0,
                    skipped=0,
                    budget_signal=False,
                    outcomes=(),
                )
            template_id = rows[0].template_id
            registry = get_signed_chain_registry()
            template = registry.get(template_id) if registry is not None and template_id else None
            if template is not None and len(rows) > template.budget_max_steps:
                budget_signal = True
                logger.info(
                    "chain_builder_budget_signal",
                    extra={
                        "event": "chain_builder_budget_signal",
                        "scan_id": self._scan_id,
                        "chain_id": chain_id,
                        "steps": len(rows),
                        "budget_max": template.budget_max_steps,
                    },
                )
            pending = [r for r in rows if r.status in ("planned", "running")]
            for row in pending:
                outcome = await self._execute_step(row)
                outcomes.append(outcome)
                await session.commit()
        done = sum(1 for o in outcomes if o.status == "done")
        failed = sum(1 for o in outcomes if o.status == "failed")
        skipped = sum(1 for o in outcomes if o.status == "skipped")
        logger.info(
            "chain_builder_executed",
            extra={
                "event": "chain_builder_executed",
                "scan_id": self._scan_id,
                "chain_id": chain_id,
                "planned": len(pending) if rows else 0,
                "done": done,
                "failed": failed,
                "skipped": skipped,
                "budget_signal": budget_signal,
            },
        )
        return ChainRunSummary(
            chain_id=chain_id,
            template_id=template_id,
            planned=len(pending) if rows else 0,
            done=done,
            failed=failed,
            skipped=skipped,
            budget_signal=budget_signal,
            outcomes=tuple(outcomes),
        )

    async def run(self, template_id: str | None = None) -> ChainRunSummary | None:
        """Plan (idempotent) + execute in one call; ``None`` when no registry/template."""
        rows = await self.plan(template_id)
        if not rows:
            return None
        return await self.execute(rows[0].chain_id)

    # -- internals ---------------------------------------------------------------

    @staticmethod
    def _select_template(registry: Any, template_id: str | None) -> ChainTemplate | None:
        if template_id:
            template = registry.get(template_id)
            if template is None:
                logger.warning(
                    "chain_builder_template_missing",
                    extra={
                        "event": "chain_builder_template_missing",
                        "template_id": template_id,
                    },
                )
            return template
        templates = registry.all_templates()
        for template in templates:
            if template.chain_id == _DEFAULT_TEMPLATE_ID:
                return template
        return templates[0] if templates else None

    async def _load_rows(self, session: Any, chain_id: str) -> list[ChainStep]:
        res = await session.execute(
            select(ChainStep)
            .where(ChainStep.scan_id == self._scan_id, ChainStep.chain_id == chain_id)
            .order_by(ChainStep.depth, ChainStep.id)
        )
        return list(res.scalars().all())

    async def _execute_step(self, row: ChainStep) -> ChainStepOutcome:
        step = dict(row.step or {})
        step_id = str(step.get("step_id") or row.id)
        tool = str(step.get("tool") or "")
        row.status = "running"

        registry = get_signed_chain_registry()
        descriptor = registry.resolve_tool(tool) if registry is not None and tool else None
        if descriptor is None:
            row.status = "skipped"
            row.step = {**step, "skip_reason": "tool_unavailable"}
            logger.info(
                "chain_step_skipped",
                extra={
                    "event": "chain_step_skipped",
                    "scan_id": self._scan_id,
                    "chain_id": row.chain_id,
                    "step_id": step_id,
                    "tool": tool,
                    "reason": "tool_unavailable",
                },
            )
            return ChainStepOutcome(step_id=step_id, status="skipped", detail="tool_unavailable")

        target = str(step.get("target") or self._target)
        kind = _step_target_kind(step.get("target_kind")) or _infer_target_kind(target)
        result = await run_signed_tool(
            tool,
            target,
            timeout=self._step_timeout,
            scan_id=self._scan_id,
            tenant_id=self._tenant_id,
            target_kind=kind,
            auto_approve=self._auto_approve,
        )
        if result is None:
            row.status = "skipped"
            row.step = {**step, "skip_reason": "signed_path_unavailable"}
            return ChainStepOutcome(
                step_id=step_id, status="skipped", detail="signed_path_unavailable"
            )

        exit_code = int(result.get("exit_code", -1))
        duration_ms = int(result.get("duration_ms", 0))
        if exit_code == 0:
            row.status = "done"
            row.step = {
                **step,
                "output_excerpt": str(result.get("stdout") or "")[:_OUTPUT_EXCERPT_CHARS],
                "duration_ms": duration_ms,
            }
            row.error = None
            return ChainStepOutcome(
                step_id=step_id, status="done", exit_code=exit_code, duration_ms=duration_ms
            )
        error = str(result.get("stderr") or "")[:_ERROR_EXCERPT_CHARS]
        row.status = "failed"
        row.step = {
            **step,
            "error_excerpt": error,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
        }
        row.error = error or f"exit_code={exit_code}"
        return ChainStepOutcome(
            step_id=step_id,
            status="failed",
            detail=error,
            exit_code=exit_code,
            duration_ms=duration_ms,
        )

    async def _llm_adjust(self, template: ChainTemplate) -> list[dict[str, Any]] | None:
        """Optional WRB combine/modify hook (§9.2). ``None`` → template as-is."""
        if self._llm_caller is None:
            return None
        try:
            user_prompt = (
                f"Target: {self._target}\n"
                f"Template '{template.chain_id}' (v{template.version}): {template.title}\n"
                f"Description: {template.description}\n"
                f"Steps ({len(template.steps)}, budget {template.budget_max_steps} soft):\n"
                + "\n".join(
                    f"- {s.step_id} [{s.phase}] tool={s.tool} mitre={s.mitre_technique}: "
                    f"{s.hypothesis} (expect: {s.expected_evidence})"
                    for s in template.steps
                )
                + "\n\nAdapt this chain to the target: keep valid steps, drop irrelevant "
                "ones, add missing ones. Reply with ONLY a JSON object "
                '{"steps": [{"step_id": str, "phase": str, "depth": int, "hypothesis": str, '
                '"tool": str, "expected_evidence": str, "fallback": str|null, '
                '"mitre_technique": "Txxxx"|null}]}.'
            )
            text = await self._llm_caller(
                system_prompt=(
                    "You are an attack-chain planner. Adapt the given kill-chain template "
                    "to the target. Output strict JSON only."
                ),
                user_prompt=user_prompt,
                scan_id=self._scan_id,
                phase="chain_plan",
            )
            parsed = _parse_llm_plan(text)
            if parsed is not None:
                logger.info(
                    "chain_builder_llm_adjust_applied",
                    extra={
                        "event": "chain_builder_llm_adjust_applied",
                        "scan_id": self._scan_id,
                        "chain_id": template.chain_id,
                        "steps": len(parsed),
                    },
                )
                return parsed
            logger.info(
                "chain_builder_llm_adjust_rejected",
                extra={
                    "event": "chain_builder_llm_adjust_rejected",
                    "scan_id": self._scan_id,
                    "chain_id": template.chain_id,
                },
            )
        except Exception as exc:  # noqa: BLE001 — LLM is advisory; template wins
            logger.warning(
                "chain_builder_llm_adjust_failed",
                extra={
                    "event": "chain_builder_llm_adjust_failed",
                    "scan_id": self._scan_id,
                    "chain_id": template.chain_id,
                    "error": str(exc),
                },
            )
        return None


# ---------------------------------------------------------------------------
# LLM plan parsing (strict; any gap → template fallback)
# ---------------------------------------------------------------------------

_REQUIRED_STEP_KEYS = ("step_id", "phase", "depth", "hypothesis", "tool", "expected_evidence")


def _parse_llm_plan(text: str) -> list[dict[str, Any]] | None:
    """Parse a strict ``{"steps": [...]}`` plan from LLM output, or ``None``."""
    if not text:
        return None
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        payload = json.loads(text[start : end + 1])
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    raw_steps = payload.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        return None
    steps: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in raw_steps:
        if not isinstance(raw, dict):
            return None
        if any(key not in raw for key in _REQUIRED_STEP_KEYS):
            return None
        step_id = str(raw["step_id"]).strip()
        if not step_id or step_id in seen:
            return None
        seen.add(step_id)
        depth = raw["depth"]
        if not isinstance(depth, int) or isinstance(depth, bool) or depth < 0:
            return None
        step: dict[str, Any] = {
            "step_id": step_id,
            "phase": str(raw["phase"]).strip(),
            "depth": depth,
            "hypothesis": str(raw["hypothesis"]).strip(),
            "tool": str(raw["tool"]).strip(),
            "expected_evidence": str(raw["expected_evidence"]).strip(),
        }
        fallback = raw.get("fallback")
        step["fallback"] = (
            str(fallback).strip() if isinstance(fallback, str) and fallback.strip() else None
        )
        mitre = raw.get("mitre_technique")
        if isinstance(mitre, str) and re.match(r"^T\d{4}$", mitre.strip()):
            step["mitre_technique"] = mitre.strip()
        else:
            step["mitre_technique"] = None
        steps.append(step)
    return steps
