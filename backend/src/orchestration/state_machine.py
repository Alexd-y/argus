"""ScanStateMachine — transitions between phases, DB recording."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
import uuid
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import String, cast, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.schemas import DEFAULT_GENERATE_ALL_FORMATS, ReportSummary
from src.core.config import settings
from src.core.observability import (
    record_phase_duration,
    record_tool_run,
    trace_phase,
)
from src.db.models import (
    Evidence,
    Finding,
    PhaseInput,
    PhaseOutput,
    Policy,
    Report,
    Scan,
    ScanEvent,
    ScanStep,
    ScanTimeline,
)
from src.findings.cvss_auto_score import CVSSAutoScorer
from src.governance.engagement import ScopeViolation
from src.governance.scope_enforcement import enforce_engagement_scope
from src.llm.invocation_outcome import OutcomeRecord, persist_invocation_outcomes
from src.llm.telemetry import llm_telemetry_scope
from src.mcp.services.notifications import (
    DiscordNotifier,
    GitHubIssuesNotifier,
    NotificationDispatcher,
    NotificationEvent,
    NotificationSeverity,
)
from src.orchestration.adaptive_phase import adaptive_coverage_snapshot
from src.orchestration.aggressive_exploit_tools import (
    maybe_run_aggressive_exploit_tools,
)
from src.orchestration.auth_config import TargetConfig
from src.orchestration.binary_analysis import (
    BinaryAnalysisRequest,
    detect_binary_type,
    run_binary_analysis,
)
from src.orchestration.budget_scan_registry import unregister_scan_ledger
from src.orchestration.budget_scan_wiring import register_scan_budget_ledger
from src.orchestration.cost_aware_reasoning import (
    BudgetEnforcer,
    CostTracker,
    register_cost_tracker,
    unregister_cost_tracker,
)
from src.orchestration.ephemeral_worker import EphemeralWorkerPool
from src.orchestration.episodic_memory import EpisodicEntry, EpisodicMemory
from src.orchestration.evidence_chain import EvidenceChain
from src.orchestration.execution_mode_context import (
    attach_execution_mode_to_input,
    extract_execution_mode,
    is_lab_lease_active_from_options,
)
from src.orchestration.exploit_verification_microvm import (
    ExploitVerificationMicroVM,
    VerificationRequest,
)
from src.orchestration.exploit_verify import verify_exploit_poc_async
from src.orchestration.exploitation_queue import ExploitationQueue, ExploitHypothesis
from src.orchestration.finding_adjudication import adjudicate_finding_tier
from src.orchestration.handlers import (
    run_exploit_attempt,
    run_exploit_verify,
    run_post_exploitation,
    run_quick_fuzz,
    run_recon,
    run_reporting,
    run_source_analysis,
    run_threat_modeling,
    run_vuln_analysis,
)
from src.orchestration.phase_resume import (
    ResumeDecision,
    compute_resume_plan,
    freeze_scan_scope,
    get_completed_phases,
    restore_phase_context,
)
from src.orchestration.phases import (
    PHASE_ORDER,
    PHASE_PROGRESS,
    ExploitationOutput,
    ExploitationSubPhase,
    PostExploitationOutput,
    QuickFuzzOutput,
    ReconOutput,
    ReportingOutput,
    ScanPhase,
    SourceAnalysisOutput,
    ThreatModelOutput,
    VulnAnalysisOutput,
)
from src.orchestration.poc_watermarking import stamp_payload
from src.orchestration.raw_phase_artifacts import RawPhaseSink
from src.orchestration.re_verification import (
    ReVerificationRequest,
    ReVerificationTracker,
)
from src.orchestration.scan_events import ScanEvent as _ScanEvent
from src.orchestration.scan_events import ScanEventBus
from src.orchestration.scope_integration import rules_of_engagement_to_prompt_context
from src.orchestration.self_pentest import SelfPentestRunner
from src.orchestration.tenant_isolation import TenantIsolationGuard
from src.owasp_top10_2025 import parse_owasp_category
from src.pipeline.contracts.evidence_scales import validation_for_tier
from src.pipeline.contracts.finding_dto import EvidenceTier
from src.policy.scan_queue import notify_scan_finished
from src.quick.budget import QuickBudgetError
from src.quick.cancellation import (
    ScanCancelledError,
    propagate_scan_cancellation,
    scan_row_is_cancelled,
)
from src.quick.resolver import QuickProfileResolver, UnknownQuickProfileError
from src.quick.scheduler import (
    get_quick_budget_manager,
    quick_deadline_reached,
    quick_should_stop_discovery,
)
from src.quick.schemas import coerce_quick_config
from src.quick.workflow import (
    DISCOVERY_PHASES,
    SKIPPED_BY_QUICK_PROFILE,
    VERIFICATION_AND_REPORT_PHASES,
    is_quick_execution,
    skip_reason_for_phase,
    skipped_phase_payload,
    skipped_phases_for_options,
)
from src.recon.recon_runtime import build_recon_runtime_config
from src.recon.sandbox_tool_runner import clear_tool_availability_cache
from src.recon.step_registry import plan_recon_steps
from src.recon.vulnerability_analysis.finding_stable_id import (
    assign_stable_finding_ids,
    compute_stable_finding_id,
)
from src.reports.bundle_enqueue import (
    DEFAULT_REPORT_TIER,
    enqueue_generate_all_bundle,
    report_tier_for_scan,
    schedule_generate_all_reports_task_safe,
)
from src.reports.evidence_materializer import (
    build_finding_evidence_rows,
    build_observation_poc,
)
from src.reports.finding_metadata import (
    clip_optional_text,
    normalize_confidence,
    normalize_evidence_refs,
    normalize_evidence_type,
    resolve_finding_cross_refs,
)
from src.storage.s3 import object_key_exists, upload_finding_poc_json
from src.tools.executor import flush_tool_runs

logger = logging.getLogger(__name__)

_SCAN_HEARTBEAT_SEC = 30


# ---------------------------------------------------------------------------
# Heartbeat / raw snapshot helpers
# ---------------------------------------------------------------------------


async def _heartbeat_loop(
    session: AsyncSession,
    scan_id: str,
    interval_sec: int,
) -> None:
    """Периодически обновляет Scan.last_heartbeat. Выходит если скан cancelled."""
    while True:
        await asyncio.sleep(interval_sec)
        try:
            result = await session.execute(
                select(Scan.status).where(cast(Scan.id, String) == scan_id)
            )
            current_status = result.scalar_one_or_none()
            if current_status == "cancelled":
                logger.warning(
                    "Скан отменён — heartbeat остановлен",
                    extra={"scan_id": scan_id},
                )
                return
            await session.execute(
                update(Scan)
                .where(cast(Scan.id, String) == scan_id)
                .values(last_heartbeat=func.now())
            )
            await session.commit()
        except Exception:
            logger.exception("Heartbeat update failed", extra={"scan_id": scan_id})


async def _upload_raw_phase_snapshot(
    tenant_id: str,
    scan_id: str,
    phase_key: str,
    artifact_type: str,
    payload: dict,
) -> None:
    """Best-effort MinIO raw artifact; failures are logged inside upload_raw_artifact."""
    sink = RawPhaseSink(tenant_id, scan_id, phase_key)
    await asyncio.to_thread(sink.upload_json, artifact_type, payload)


# ---------------------------------------------------------------------------
# Exceptions / stable-ID helpers / approval flags
# ---------------------------------------------------------------------------


class ExploitationApprovalRequiredError(Exception):
    """Raised when exploitation phase requires approval and scan is not approved."""


class LabLeaseRequiredError(Exception):
    """Raised when LAB mode is requested without a usable execution lease."""


def _ensure_quick_budget(scan_id: str, tenant_id: str, options: dict) -> None:
    """Open wall-clock leases for Quick. Idempotent if the scan is already registered."""
    manager = get_quick_budget_manager()
    if manager.is_open(scan_id):
        return
    config = coerce_quick_config(options.get("quick_config"))
    if config is None:
        profile_raw = str(options.get("quick_profile") or "balanced")
        resolver = QuickProfileResolver()
        try:
            config = resolver.resolve(tenant_id, profile_raw)
        except UnknownQuickProfileError:
            config = resolver.resolve(tenant_id, "balanced")
    started = options.get("started_at")
    if not isinstance(started, datetime):
        started = datetime.now(tz=UTC)
    try:
        snapshot = manager.open_scan(
            tenant_id=tenant_id,
            scan_id=scan_id,
            config=config,
            started_at=started,
        )
        options["deadline_at"] = snapshot.deadline_at.isoformat()
        # Persist as a JSON-serializable dict: scan.options is stored in a JSON
        # column, so a raw QuickScanConfig here breaks SQLAlchemy serialization.
        options["quick_config"] = config.model_dump(mode="json")
    except QuickBudgetError as exc:
        if getattr(exc, "code", "") != "scan_budget_already_open":
            logger.warning(
                "quick_budget_open_failed",
                extra={
                    "event": "quick_budget_open_failed",
                    "scan_id": scan_id,
                    "code": getattr(exc, "code", ""),
                },
            )


def _apply_skipped_phase_to_ctx(
    phase: ScanPhase,
    ctx: ScanContext,
    payload: dict[str, Any],
    target: str,
) -> None:
    reason = str(payload.get("skip_reason") or "")
    if phase == ScanPhase.SOURCE_ANALYSIS:
        ctx.source_out = SourceAnalysisOutput(skipped=True, summary=reason)
    elif phase == ScanPhase.RECON:
        assets = [target] if target else []
        ctx.recon_out = ReconOutput(assets=assets)
    elif phase == ScanPhase.QUICK_FUZZ:
        ctx.quick_fuzz_out = QuickFuzzOutput()
    elif phase == ScanPhase.THREAT_MODELING:
        ctx.threat_out = ThreatModelOutput(threat_model={"skipped": True, "reason": reason})
    elif phase == ScanPhase.VULN_ANALYSIS:
        ctx.vuln_out = VulnAnalysisOutput(findings=[])
    elif phase == ScanPhase.EXPLOITATION:
        ctx.exploit_out = ExploitationOutput(exploits=[], evidence=[])
    elif phase == ScanPhase.POST_EXPLOITATION:
        ctx.post_out = PostExploitationOutput()


async def _persist_quick_phase_skip(
    *,
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    phase: ScanPhase,
    ctx: ScanContext,
    target: str,
    reason: str,
    order_index: int,
    progress: int,
) -> None:
    payload = skipped_phase_payload(phase, reason)
    _apply_skipped_phase_to_ctx(phase, ctx, payload, target)
    step = await _record_step(session, tenant_id, scan_id, phase, "skipped", order_index)
    await _persist_phase_output(session, tenant_id, scan_id, phase.value, payload)
    await _record_event(
        session,
        tenant_id,
        scan_id,
        "phase_skipped",
        phase.value,
        progress,
        message=f"Skipped {phase.value}",
        data=payload,
    )
    logger.info(
        "quick_phase_skipped",
        extra={
            "event": "quick_phase_skipped",
            "scan_id": scan_id,
            "phase": phase.value,
            "skip_reason": reason,
            "step_id": step.id,
        },
    )
    await session.commit()


def _quick_phase_skip_reason(
    phase: ScanPhase,
    *,
    scan_id: str,
    options: dict,
    resume_decision: ResumeDecision | None,
) -> str | None:
    if resume_decision is ResumeDecision.SKIPPED_BY_PROFILE:
        return skip_reason_for_phase(phase)
    if not is_quick_execution(options):
        return None
    if phase in SKIPPED_BY_QUICK_PROFILE:
        return skip_reason_for_phase(phase)
    deadline = quick_deadline_reached(scan_id, options)
    stop_discovery = quick_should_stop_discovery(scan_id, options)
    if deadline and phase not in VERIFICATION_AND_REPORT_PHASES:
        return "deadline_reached"
    if stop_discovery and phase in DISCOVERY_PHASES and phase is not ScanPhase.REPORTING:
        if phase in VERIFICATION_AND_REPORT_PHASES:
            return None
        if (
            phase is ScanPhase.RECON
            or phase is ScanPhase.QUICK_FUZZ
            or phase is ScanPhase.SOURCE_ANALYSIS
        ):
            return "deadline_reached"
    return None


_FID_PK_COLLISION_NS = uuid.UUID("018f4a2e-7c8b-7b4d-8e0e-6b6579317431")


def _unique_finding_dicts(findings: list[dict]) -> list[dict]:
    """Drop duplicate references to the same dict (avoids one row overwriting finding_id twice)."""
    seen: set[int] = set()
    out: list[dict] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        oid = id(f)
        if oid in seen:
            continue
        seen.add(oid)
        out.append(f)
    return out


def _dedupe_finding_ids_after_assign(
    findings: list[dict],
    *,
    scan_id: str | None = None,
) -> None:
    """Guarantee unique ``finding_id`` strings in-memory (avoids IntegrityError on bulk insert)."""
    seen: set[str] = set()
    for idx, f in enumerate(findings):
        if not isinstance(f, dict):
            continue
        raw = str(f.get("finding_id") or "").strip()
        try:
            pk = str(uuid.UUID(raw)) if raw else compute_stable_finding_id(f, scan_id=scan_id)
        except (ValueError, TypeError, AttributeError):
            pk = compute_stable_finding_id(f, scan_id=scan_id)
        if pk in seen:
            pk = str(
                uuid.uuid5(
                    _FID_PK_COLLISION_NS,
                    f"finding-pk-list-dedup:{pk}:{idx}:v1",
                )
            )
        f["finding_id"] = pk
        seen.add(pk)


def _resolve_unique_finding_pk(
    proposed: str,
    used: set[str],
    *,
    scan_id: str,
    row_index: int,
) -> str:
    """Ensure primary key is unique within this persist batch (duplicate dicts / ID collisions)."""
    pk = proposed
    n = 0
    while pk in used:
        n += 1
        pk = str(
            uuid.uuid5(
                _FID_PK_COLLISION_NS,
                f"finding-pk-collision:{proposed}:{scan_id}:{row_index}:{n}",
            )
        )
    if n:
        logger.warning(
            json.dumps(
                {
                    "event": "finding_pk_collision_resolved",
                    "scan_id": scan_id,
                    "row_index": row_index,
                    "attempts": n,
                },
                ensure_ascii=False,
            )
        )
    used.add(pk)
    return pk


def _scan_approval_flags_from_options(options: dict | None) -> dict[str, bool] | None:
    """Parse ``scan_approval_flags`` from scan options (WEB-006); None if absent or invalid."""
    if not options or not isinstance(options, dict):
        return None
    raw = options.get("scan_approval_flags")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        return None
    return {str(k).strip().lower(): bool(v) for k, v in raw.items()}


def _phase_to_progress(phase: ScanPhase) -> int:
    """Map phase to progress 0..100 (source_analysis 5, recon 15, quick_fuzz 35, threat_modeling 45, vuln_analysis 55, exploitation 70, post_exploitation 85, reporting 100)."""
    return PHASE_PROGRESS.get(phase.value, 0)


# ---------------------------------------------------------------------------
# DB persistence helpers
# ---------------------------------------------------------------------------


async def _record_step(
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    phase: ScanPhase,
    status: str,
    order_index: int,
) -> ScanStep:
    """Create scan_step record. Returns the step for later status update."""
    step = ScanStep(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        scan_id=scan_id,
        step_name=phase.value,
        status=status,
        order_index=order_index,
    )
    session.add(step)
    return step


async def _record_event(
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    event: str,
    phase: str,
    progress: int | None,
    message: str | None = None,
    data: dict | None = None,
) -> None:
    """Create scan_event record."""
    ev = ScanEvent(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        scan_id=scan_id,
        event=event,
        phase=phase,
        progress=progress,
        message=message,
        data=data,
    )
    session.add(ev)


async def _update_scan_phase_status(
    session: AsyncSession,
    scan_id: str,
    phase: str,
    status: str,
    progress: int,
) -> None:
    """Update scan.phase and scan.status."""
    await session.execute(
        update(Scan)
        .where(cast(Scan.id, String) == scan_id)
        .values(phase=phase, status=status, progress=progress)
    )


async def _persist_phase_input(
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    phase: str,
    input_data: dict,
) -> None:
    """Persist phase input to phase_inputs table."""
    pi = PhaseInput(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        scan_id=scan_id,
        phase=phase,
        input_data=input_data,
    )
    session.add(pi)


async def _persist_phase_output(
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    phase: str,
    output_data: dict,
) -> None:
    """Persist phase output to phase_outputs table."""
    po = PhaseOutput(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        scan_id=scan_id,
        phase=phase,
        output_data=output_data,
    )
    session.add(po)


async def _record_timeline_entry(
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    phase: str,
    order_index: int,
    entry: dict,
) -> None:
    """Add scan_timeline entry."""
    tl = ScanTimeline(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        scan_id=scan_id,
        phase=phase,
        order_index=order_index,
        entry=entry,
    )
    session.add(tl)


async def _check_exploitation_approval_required(
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    options: dict[str, Any] | None = None,
) -> bool:
    """
    Check if exploitation phase requires approval per tenant policy.
    Returns True if approval is required and scan is not yet approved.
    Verified LAB lease bypasses tenant exploit_approval gate.
    """
    if is_lab_lease_active_from_options(options, tenant_id=tenant_id):
        return False
    result = await session.execute(
        select(Policy).where(
            cast(Policy.tenant_id, String) == tenant_id,
            Policy.policy_type == "exploit_approval",
            Policy.enabled.is_(True),
        )
    )
    policy = result.scalar_one_or_none()
    if not policy or not policy.config:
        return False
    require = policy.config.get("require_approval")
    if not require:
        return False
    scan_result = await session.execute(select(Scan).where(cast(Scan.id, String) == scan_id))
    scan = scan_result.scalar_one_or_none()
    if not scan:
        return False
    return scan.status != "approved"


async def _enqueue_exploitation_approval(
    session: AsyncSession, *, tenant_id: str, scan_id: str, target: str
) -> None:
    """WP D — surface a pending exploitation approval in the human-in-the-loop queue.

    This does NOT add a second gate: the existing ``exploit_approval`` Policy gate
    (:func:`_check_exploitation_approval_required`) stays the sole blocker. This only
    records the pending approval (idempotently) in the WP D approvals surface so an
    operator can see + act on it; approving there sets ``scan.status='approved'`` and
    resumes the scan through the SAME mechanism. Best-effort — never breaks a scan
    (e.g. governance tables absent on an un-migrated DB).
    """
    try:
        from src.governance import stores as _gov_stores

        await _gov_stores.enqueue_approval_once(
            session,
            tenant_id=tenant_id,
            action="exploitation",
            target=target,
            scan_id=scan_id,
        )
    except Exception as exc:  # noqa: BLE001 — audit/visibility must never block a scan
        logger.debug(
            "exploitation_approval_enqueue_skipped",
            extra={
                "event": "exploitation_approval_enqueue_skipped",
                "scan_id": scan_id,
                "error": str(exc),
            },
        )


def _build_summary_from_findings(findings: list[dict]) -> ReportSummary:
    """Aggregate severity counts from findings."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = (f.get("severity") or "info").lower()
        if sev in counts:
            counts[sev] += 1
        else:
            counts["info"] += 1
    return ReportSummary(
        critical=counts["critical"],
        high=counts["high"],
        medium=counts["medium"],
        low=counts["low"],
        info=counts["info"],
        technologies=[],
        sslIssues=0,
        headerIssues=0,
        leaksFound=False,
    )


async def _materialise_finding_evidence(
    session: AsyncSession,
    *,
    tenant_id: str,
    scan_id: str,
    finding_id: str,
    poc_db: dict[str, Any] | None,
    evidence_refs: list[str] | None,
    description: str | None,
    reproducible_steps: str | None,
) -> None:
    """Best-effort materialisation of a finding's Evidence rows (ARGUS-WSTG-COV-1
    §Evidence).

    Evidence is *auxiliary provenance* for store-backed WSTG coverage — it must
    NEVER fail finding/report persistence or the scan. Two honest sources, in
    priority order: (1) a structured ``proof_of_concept`` (interactive PoC +
    screenshot), else (2) a passive observation backed by real ``evidence_refs``
    (TLS/headers/DNS checks whose result is a stored observation). No artifact →
    no Evidence row → not counted (never fabricated).

    Isolation contract: called post-commit against a durable finding. MinIO
    uploads are non-transactional side-effects wrapped in try/except; Evidence
    inserts run inside a SAVEPOINT so a DB error rolls back only the evidence,
    never the finding. Ids are deterministic so a retry/resume upserts
    idempotently and re-uploads overwrite the same key (no orphan accumulation).
    """
    poc_key: str | None = None
    screenshot_key: str | None = None
    uploaded_poc: dict[str, Any] | None = None
    try:
        if poc_db:
            poc_key = await asyncio.to_thread(
                upload_finding_poc_json, tenant_id, scan_id, finding_id, poc_db
            )
            uploaded_poc = poc_db
            screenshot_key = (
                str(poc_db.get("screenshot_key") or "").strip() if isinstance(poc_db, dict) else ""
            ) or None
        elif evidence_refs:
            observation_poc = build_observation_poc(
                description=description,
                evidence_refs=evidence_refs,
                reproducible_steps=reproducible_steps,
            )
            if observation_poc:
                poc_key = await asyncio.to_thread(
                    upload_finding_poc_json,
                    tenant_id,
                    scan_id,
                    finding_id,
                    observation_poc,
                )
                uploaded_poc = observation_poc
    except Exception:
        logger.warning(
            "finding_evidence_upload_failed",
            extra={"scan_id": scan_id, "finding_id": finding_id},
            exc_info=True,
        )
        return

    rows = build_finding_evidence_rows(
        tenant_id=tenant_id,
        scan_id=scan_id,
        finding_id=finding_id,
        poc_object_key=poc_key,
        screenshot_object_key=screenshot_key,
    )
    if not rows:
        return
    # Wave 2 (R-5.3.4 / criterion 4): every evidence row carries a checksum.
    # The PoC JSON object is hashed with the SAME serialisation s3 used so the
    # stored object matches (``upload_finding_poc_json`` →
    # ``json.dumps(..., ensure_ascii=False, default=str)``). The screenshot's
    # bytes are not available here (uploaded upstream), so its checksum is a
    # follow-up; the row is still tagged with its EvidenceKind.
    poc_sha256: str | None = None
    if poc_key and uploaded_poc is not None:
        try:
            poc_sha256 = hashlib.sha256(
                json.dumps(uploaded_poc, ensure_ascii=False, default=str).encode("utf-8")
            ).hexdigest()
        except (TypeError, ValueError):
            poc_sha256 = None
    try:
        async with session.begin_nested():
            for _row in rows:
                _is_poc = poc_key is not None and _row.object_key == poc_key
                _checksum = poc_sha256 if _is_poc else None
                await session.merge(
                    Evidence(
                        id=_row.id,
                        tenant_id=_row.tenant_id,
                        scan_id=_row.scan_id,
                        finding_id=_row.finding_id,
                        object_key=_row.object_key,
                        content_type=_row.content_type,
                        description=_row.description,
                        kind="parsed" if _is_poc else "screenshot",
                        checksum_algorithm="sha256" if _checksum else None,
                        checksum_value=_checksum,
                    )
                )
    except Exception:
        logger.warning(
            "finding_evidence_persist_failed",
            extra={"scan_id": scan_id, "finding_id": finding_id},
            exc_info=True,
        )


async def _materialise_scan_evidence(
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
) -> int:
    """Post-commit, best-effort Evidence materialisation for a scan's findings
    (ARGUS-WSTG-COV-1 §Evidence).

    Runs AFTER findings are committed so MinIO artifacts are only ever written
    for durable findings — orphan-free by construction (deterministic keys also
    make re-runs overwrite rather than accumulate). Reads ``proof_of_concept`` /
    ``evidence_refs`` back from the committed Finding rows. Never raises; a
    failure here can never affect scan completion.

    Returns the number of findings processed (for logging/tests).
    """
    result = await session.execute(
        select(Finding).where(
            cast(Finding.scan_id, String) == scan_id,
            cast(Finding.tenant_id, String) == tenant_id,
        )
    )
    findings = list(result.scalars().all())
    for finding in findings:
        poc = finding.proof_of_concept if isinstance(finding.proof_of_concept, dict) else None
        refs = finding.evidence_refs if isinstance(finding.evidence_refs, list) else None
        await _materialise_finding_evidence(
            session,
            tenant_id=tenant_id,
            scan_id=scan_id,
            finding_id=finding.id,
            poc_db=poc,
            evidence_refs=refs,
            description=finding.description,
            reproducible_steps=finding.reproducible_steps,
        )
    try:
        await session.commit()
    except Exception:
        logger.warning(
            "scan_evidence_commit_failed",
            extra={"scan_id": scan_id},
            exc_info=True,
        )
        with suppress(Exception):
            await session.rollback()
    return len(findings)


# Wave 5 (R-9.11) — finding sources whose proposals are LLM-origin and thus
# attributed to the primary WRB model (WRB-001/WRB-002: pentest analysis and
# Cairn both run on WhiteRabbitNeo). Tool/recon/heuristic sources are not
# model-proposed and carry no producing model.
_WRB_MODEL = "taico-ai/WhiteRabbitNeo-v3-7B"
_LLM_ORIGIN_SOURCES = frozenset({"llm_deep_review", "cairn", "adaptive_loop"})


def _resolve_finding_model(finding: dict) -> str:
    """Best-effort producing-model attribution for a finding (R-9.11).

    Prefers an explicit ``source_model`` a producer stamped; otherwise attributes
    LLM-origin sources to WRB; tool-derived findings get no model.
    """
    explicit = str(finding.get("source_model") or "").strip()
    if explicit:
        return explicit
    if str(finding.get("source") or "").strip() in _LLM_ORIGIN_SOURCES:
        return _WRB_MODEL
    return ""


def _detection_demonstrated_summary(finding: dict[str, Any]) -> str:
    """One-line exploit summary when the DETECTION tool itself already demonstrated
    execution (so ``exploit_demonstrated`` is a fact), else ``""``.

    Some detections ARE the demonstration and need no separate exploitation step:
    * a headless-browser-verified XSS — the reflected verifier or the DOM-XSS sweep
      actually executed the payload (a JS dialog fired with our canary); and
    * a sqlmap finding, which the parser only emits once sqlmap confirmed
      injectability (a parameter + a working payload).

    This sets only the factual flag/summary; it never raises ``evidence_tier`` —
    that stays the arbiter's artifact-driven verdict (see persist below).
    """
    poc = finding.get("proof_of_concept")
    poc = poc if isinstance(poc, dict) else {}
    if poc.get("verified_via_browser") is True or poc.get("browser_alert_text"):
        return "Headless browser executed the payload (JS dialog fired with the canary)."
    tool = str(poc.get("tool") or finding.get("source_tool") or "").lower()
    if "sqlmap" in tool and (
        poc.get("payload") or poc.get("replay_command") or finding.get("payload")
    ):
        return "sqlmap confirmed the injection with a working payload."
    return ""


async def _persist_report_and_findings(
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    target: str,
    report_out: ReportingOutput,
    vuln_out: VulnAnalysisOutput | None,
    recon_out: ReconOutput | None,
) -> None:
    """Persist Report and Findings to DB after reporting phase."""
    # Idempotent re-finalize guard (resume / stuck-scan recovery path). When a
    # scan is resumed with the reporting phase already marked complete,
    # _finalize_scan runs again but the reporting handler does NOT re-run, so
    # ctx.report_out is None. Without this guard two failures result:
    #   (1) dereferencing ``report_out.report`` below raises AttributeError and
    #       crashes the whole scan (observed: stuck scan re-driven by
    #       recover_stuck fails at finalize);
    #   (2) when report_out *is* present on a resume, a brand-new Report row
    #       (random uuid PK) is persisted every time, so a scan that resumes N
    #       times accumulates N duplicate reports.
    # If a Report already exists for this scan, finalize has nothing to do.
    existing_report_id = (
        (await session.execute(select(Report.id).where(Report.scan_id == scan_id).limit(1)))
        .scalars()
        .first()
    )
    if existing_report_id is not None:
        logger.info(
            "persist_report_skipped_already_finalized",
            extra={
                "event": "persist_report_skipped_already_finalized",
                "scan_id": scan_id,
            },
        )
        return
    if report_out is None:
        # Reporting marked complete but its output was neither repopulated on
        # resume nor previously persisted — reconstruct a minimal reporting
        # output; the summary is rebuilt from the persisted findings below.
        report_out = ReportingOutput(report={})

    report_id = str(uuid.uuid4())
    findings_raw = list(vuln_out.findings) if vuln_out and vuln_out.findings else []
    findings_raw = _unique_finding_dicts(findings_raw)

    try:
        _cvss_scorer = CVSSAutoScorer()
        _cvss_scorer.score_all_findings(findings_raw)
    except Exception as _cvss_exc:
        logger.warning(
            "cvss_auto_score_failed",
            extra={"scan_id": scan_id, "error": str(_cvss_exc)},
        )

    assign_stable_finding_ids(findings_raw, scan_id=scan_id)
    _dedupe_finding_ids_after_assign(findings_raw, scan_id=scan_id)
    report_dict = report_out.report or {}

    summary_dict = report_dict.get("summary") or {}
    if summary_dict and isinstance(summary_dict, dict):
        summary = ReportSummary(
            critical=int(summary_dict.get("critical", 0)),
            high=int(summary_dict.get("high", 0)),
            medium=int(summary_dict.get("medium", 0)),
            low=int(summary_dict.get("low", 0)),
            info=int(summary_dict.get("info", 0)),
            technologies=summary_dict.get("technologies", []) or [],
            sslIssues=int(summary_dict.get("sslIssues", 0)),
            headerIssues=int(summary_dict.get("headerIssues", 0)),
            leaksFound=bool(summary_dict.get("leaksFound", False)),
        )
    else:
        summary = _build_summary_from_findings(findings_raw)

    technologies = report_dict.get("technologies") or []
    if not technologies and recon_out:
        technologies = list(recon_out.assets)[:20]

    # Tier of the base/finalize report must equal the scan's own tier
    # (quick→midgard, light→asgard, deep→valhalla). Leaving it at the model
    # default (``midgard``) made a light/deep scan carry a stray cross-tier
    # midgard row that the customer tier-gate then 403s — acceptance #1 wants
    # exactly the scan's own tier and no other-tier rows. The bundle rows
    # (``enqueue_generate_all_bundle``) already set this; this is the anchor row.
    from src.db.models import Scan as _ScanModel

    _scan_row = (
        await session.execute(select(_ScanModel).where(_ScanModel.id == scan_id).limit(1))
    ).scalar_one_or_none()
    base_tier = report_tier_for_scan(_scan_row) if _scan_row is not None else DEFAULT_REPORT_TIER

    report = Report(
        id=report_id,
        tenant_id=tenant_id,
        scan_id=scan_id,
        target=target,
        tier=base_tier,
        summary={
            **summary.model_dump(),
            "ai_insights": report_dict.get("ai_insights") or [],
            "baseline": report_dict.get("baseline"),
            "wstg": report_dict.get("wstg"),
        },
        technologies=technologies if technologies else None,
        # F1.5 — the finalize "anchor" row holds the scan's summary/findings but is
        # not a customer deliverable; tag it so listings and selection skip it and
        # prefer the generate-all bundle row(s).
        report_metadata={"role": "anchor"},
    )
    session.add(report)
    await session.flush()

    # Pass 1 — resolve every finding's stable UUID primary key and build a map
    # from the transient LLM finding id (e.g. ``finding_3``) to that UUID so
    # intra-scan cross-references in evidence_refs can be rewritten to a
    # resolvable ``finding:<uuid>`` form (they are otherwise orphaned once the
    # original id is replaced below).
    used_finding_pks: set[str] = set()
    resolved_pks: list[str] = []
    orig_to_pk: dict[str, str] = {}
    for row_index, f in enumerate(findings_raw):
        fid_raw = str(f.get("finding_id") or "").strip()
        try:
            finding_pk = (
                str(uuid.UUID(fid_raw))
                if fid_raw
                else compute_stable_finding_id(f, scan_id=scan_id)
            )
        except (ValueError, TypeError, AttributeError):
            finding_pk = compute_stable_finding_id(f, scan_id=scan_id)
        finding_pk = _resolve_unique_finding_pk(
            finding_pk,
            used_finding_pks,
            scan_id=scan_id,
            row_index=row_index,
        )
        resolved_pks.append(finding_pk)
        if fid_raw:
            orig_to_pk.setdefault(fid_raw, finding_pk)

    # Pass 2 — persist findings using the precomputed keys and rewritten refs.
    _outcome_rows: list[OutcomeRecord] = []
    for row_index, f in enumerate(findings_raw):
        finding_pk = resolved_pks[row_index]
        poc_blob = f.get("proof_of_concept")
        poc_db = poc_blob if isinstance(poc_blob, dict) and poc_blob else None
        ow_raw = f.get("owasp_category")
        owasp_val = (
            parse_owasp_category(ow_raw.strip())
            if isinstance(ow_raw, str) and ow_raw.strip()
            else None
        )
        conf = normalize_confidence(f.get("confidence"), default="likely")
        ev_type = normalize_evidence_type(f.get("evidence_type"))
        ev_refs = resolve_finding_cross_refs(
            normalize_evidence_refs(f.get("evidence_refs")),
            orig_to_pk,
            self_pk=finding_pk,
        )
        rep_steps = clip_optional_text(f.get("reproducible_steps"), 16_000)
        app_notes = clip_optional_text(f.get("applicability_notes"), 8_000)
        f["finding_id"] = finding_pk
        # R-5.1.2 (wave 3, etap 4b): the artifact-driven arbiter is the source
        # of truth for the evidence tier. It caps any tier the finding's
        # collected artifacts (HAR/PCAP/screenshot + negative control + class
        # bar) do not justify — cap-only, and only for findings in its domain
        # (heuristic findings with no artifacts/class keep their tier). In
        # shadow mode (``evidence_arbiter_enforced`` off) the verdict is still
        # computed and logged, but the model tier is persisted unchanged.
        _adj = None
        try:
            _adj = adjudicate_finding_tier(f, verify_artifact=object_key_exists)
            _et = _adj.tier if settings.evidence_arbiter_enforced else _adj.model_tier
            if _adj.applicable and _adj.model_tier != _adj.arbiter_tier:
                logger.info(
                    "evidence_arbiter_verdict",
                    extra={
                        "event": "evidence_arbiter_verdict",
                        "scan_id": scan_id,
                        "finding_id": finding_pk,
                        "model_tier": _adj.model_tier,
                        "arbiter_tier": _adj.arbiter_tier,
                        "applied_tier": _et,
                        "enforced": settings.evidence_arbiter_enforced,
                        "reasons": list(_adj.reasons),
                    },
                )
            if _adj.reasons:
                f["evidence_tier_reasons"] = list(_adj.reasons)
        except Exception:
            # Tier adjudication must never break finding persistence: fall back
            # to the finding's existing tier (honest wave-1 behaviour).
            logger.warning(
                "evidence_arbiter_failed",
                extra={"scan_id": scan_id, "finding_id": finding_pk},
                exc_info=True,
            )
            _et_raw = f.get("evidence_tier")
            _et = (
                int(_et_raw)
                if isinstance(_et_raw, (int, float))
                and not isinstance(_et_raw, bool)
                and 1 <= int(_et_raw) <= 4
                else None
            )
        # R-9.2 (wave 5): buffer the LLM-proposal → arbiter-verdict link for this
        # finding; persisted in an isolated session after the loop so it can
        # never break finding persistence.
        if _adj is not None:
            _outcome_rows.append(
                OutcomeRecord(
                    finding_id=finding_pk,
                    vuln_class=str(
                        f.get("category") or f.get("vuln_class") or f.get("owasp_category") or ""
                    )[:64],
                    phase=str(f.get("phase") or "")[:32],
                    task=str(f.get("source_task") or f.get("task") or "")[:32],
                    model=_resolve_finding_model(f)[:128],
                    model_tier=_adj.model_tier,
                    arbiter_tier=_adj.arbiter_tier,
                    applicable=_adj.applicable,
                )
            )
        # R-5.1.4: the ``validation`` (evidence-strength) axis is a pure
        # derivation of the canonical tier (the arbiter's verdict), never an
        # independent judgement. NULL only when no tier is known yet.
        _validation = validation_for_tier(EvidenceTier(_et)).value if _et is not None else None
        _pa = f.get("payload_attempted")
        _ps = f.get("payload_successful")
        _tp = f.get("taint_path")
        _cl = str(f.get("code_location", ""))[:500] if f.get("code_location") else None
        _adv = f.get("adversarial_score")
        _adv = float(_adv) if isinstance(_adv, (int, float)) else None
        _eds = f.get("exploit_demonstrated")
        _es = str(f.get("exploit_summary", ""))[:2000] if f.get("exploit_summary") else None
        # When the detection tool itself demonstrated execution (browser-verified
        # XSS / sqlmap-confirmed injection) but the exploitation phase did not set
        # the flag (e.g. its executor has no re-confirmation tool for a DOM sink),
        # carry that fact through so exploit_demonstrated + the summary reach the
        # report. Factual only — evidence_tier stays the arbiter's verdict.
        if not _eds:
            _det_summary = _detection_demonstrated_summary(f)
            if _det_summary:
                _eds = True
                _es = _es or _det_summary
        _cvss_vec = str(f.get("cvss_vector", ""))[:100] if f.get("cvss_vector") else None
        _dedup = str(f.get("dedup_status", "unchecked"))[:20] if f.get("dedup_status") else None
        finding = Finding(
            id=finding_pk,
            tenant_id=tenant_id,
            scan_id=scan_id,
            report_id=report_id,
            severity=str(f.get("severity", "info"))[:20],
            title=str(f.get("title", "Unknown"))[:500],
            description=str(f.get("description", "")) if f.get("description") else None,
            cwe=str(f.get("cwe", ""))[:20] if f.get("cwe") else None,
            cvss=float(f["cvss"]) if isinstance(f.get("cvss"), (int, float)) else None,
            owasp_category=owasp_val,
            proof_of_concept=poc_db,
            confidence=conf,
            evidence_type=ev_type,
            evidence_refs=ev_refs,
            reproducible_steps=rep_steps,
            applicability_notes=app_notes,
            evidence_tier=_et,
            validation=_validation,
            payload_attempted=_pa if isinstance(_pa, list) else None,
            payload_successful=_ps if isinstance(_ps, list) else None,
            taint_path=_tp if isinstance(_tp, list) else None,
            code_location=_cl,
            adversarial_score=_adv,
            exploit_demonstrated=bool(_eds) if _eds is not None else None,
            exploit_summary=_es,
            cvss_vector=_cvss_vec,
            dedup_status=_dedup,
            compliance=f.get("compliance") if isinstance(f.get("compliance"), list) else None,
            # R-18 evidence chain: persist the producing tool so a medium+ finding
            # traces to a validator in the report (the Finding table has no dedicated
            # tool_run_id/validator column, so it goes in the provenance JSONB). Only
            # set when a producer is known — a finding with no source_tool honestly
            # stays unattributed and the provability gate still flags it.
            provenance=(
                {"source_tool": str(f.get("source_tool"))} if f.get("source_tool") else None
            ),
        )
        # Idempotent persist: stable UUID5 finding ids mean a phase retry / resume
        # can re-run this persist with the same ids. merge() upserts by primary
        # key (insert-or-update) so a re-run never raises a duplicate findings_pkey
        # IntegrityError that would fail an otherwise-complete scan.
        # Pure DB write: no MinIO side-effects live in this transaction, so a
        # rollback can never orphan uploaded artifacts. Evidence artifacts are
        # materialised post-commit in ``_materialise_scan_evidence`` against the
        # durable findings (proof_of_concept / evidence_refs are persisted on the
        # Finding row and re-read there). Idempotent via stable UUID5 ids.
        await session.merge(finding)
        await _record_event(
            session,
            tenant_id,
            scan_id,
            "finding",
            "reporting",
            100,
            message=f"Finding: {finding.title[:80]}",
            data={
                "severity": finding.severity,
                "title": finding.title,
                "cwe": finding.cwe,
                "cvss": finding.cvss,
            },
        )

    # Wave 5 (R-9.2): link each finding's LLM proposal to the arbiter verdict in
    # an isolated session — best-effort analytics that never breaks persistence.
    if _outcome_rows:
        await persist_invocation_outcomes(
            tenant_id=tenant_id, scan_id=scan_id, records=_outcome_rows
        )


# ---------------------------------------------------------------------------
# ScanContext — mutable state flowing through the phase pipeline
# ---------------------------------------------------------------------------


@dataclass
class ScanContext:
    """Mutable state carrying all phase outputs across the scan pipeline."""

    source_out: SourceAnalysisOutput | None = None
    recon_out: ReconOutput | None = None
    quick_fuzz_out: QuickFuzzOutput | None = None
    threat_out: ThreatModelOutput | None = None
    vuln_out: VulnAnalysisOutput | None = None
    exploit_out: ExploitationOutput | None = None
    post_out: PostExploitationOutput | None = None
    report_out: ReportingOutput | None = None


# ---------------------------------------------------------------------------
# Extracted subsystem initialization
# ---------------------------------------------------------------------------


async def _init_scan_subsystems(
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
) -> dict[str, Any]:
    """Initialize optional scan subsystems (non-blocking on failure).

    Returns a dict with keys: evidence_chain, episodic_memory, cost_tracker, event_bus.
    Each value is the initialized subsystem or None.
    """
    subsystems: dict[str, Any] = {}

    evidence_chain = None
    try:
        evidence_chain = EvidenceChain(scan_id=scan_id, tenant_id=tenant_id)
        evidence_chain.add_scan_link(target_url=target)
    except Exception as _ec_exc:
        logger.warning(
            "evidence_chain_init_failed",
            extra={"scan_id": scan_id, "error": str(_ec_exc)},
        )
    subsystems["evidence_chain"] = evidence_chain

    episodic_memory = None
    try:
        episodic_memory = EpisodicMemory()
    except Exception as _em_exc:
        logger.warning(
            "episodic_memory_init_failed",
            extra={"scan_id": scan_id, "error": str(_em_exc)},
        )
    subsystems["episodic_memory"] = episodic_memory

    cost_tracker = None
    try:
        _max_cost = float(options.get("max_cost_usd", 50.0)) if options else 50.0
        _max_tokens = int(options.get("max_tokens", 2000000)) if options else 2000000
        cost_tracker = CostTracker(
            scan_id=scan_id, max_cost_usd=_max_cost, max_total_tokens=_max_tokens
        )
    except Exception as _cr_exc:
        logger.warning(
            "cost_tracker_init_failed",
            extra={"scan_id": scan_id, "error": str(_cr_exc)},
        )
    subsystems["cost_tracker"] = cost_tracker

    if cost_tracker is not None:
        try:
            register_cost_tracker(cost_tracker)
        except Exception as _reg_exc:
            logger.warning(
                "register_cost_tracker_failed",
                extra={"scan_id": scan_id, "error": str(_reg_exc)},
            )

    # §8.3 reserve-before-call: register an authoritative Postgres-backed budget
    # ledger for the scan so the LLM facade enforces caps BEFORE spend. Opt-in
    # via BUDGET_LEDGER_ENABLED and fail-soft — a store/registration failure
    # never blocks the scan (the facade simply skips budgeting when unregistered).
    if settings.budget_ledger_enabled:
        try:
            await register_scan_budget_ledger(
                scan_id=scan_id,
                tenant_id=tenant_id,
                max_cost_usd=_max_cost,
                max_total_tokens=_max_tokens,
            )
        except Exception as _bl_exc:
            logger.warning(
                "register_scan_ledger_failed",
                extra={"scan_id": scan_id, "error": str(_bl_exc)},
            )

    try:
        _guard = TenantIsolationGuard()
        if not _guard.can_start_scan(tenant_id):
            logger.warning("tenant_scan_limit_reached", extra={"tenant_id": tenant_id})
        else:
            _guard.register_scan_start(tenant_id)
    except Exception as _ti_exc:
        logger.warning(
            "tenant_isolation_init_failed",
            extra={"tenant_id": tenant_id, "error": str(_ti_exc)},
        )

    event_bus = None
    try:
        event_bus = ScanEventBus()
    except Exception as _se_exc:
        logger.warning(
            "scan_events_init_failed",
            extra={"scan_id": scan_id, "error": str(_se_exc)},
        )
    subsystems["event_bus"] = event_bus

    return subsystems


# ---------------------------------------------------------------------------
# Extracted resume-plan detection and context restoration
# ---------------------------------------------------------------------------


async def _detect_resume_plan(
    session: AsyncSession,
    scan_id: str,
    options: dict | None,
    target: str,
) -> tuple[dict[ScanPhase, ResumeDecision], ScanContext]:
    """Detect completed phases, compute resume plan, restore prior outputs.

    Returns (resume_plan: dict, ctx: ScanContext with restored outputs).
    """
    ctx = ScanContext()

    completed_phases = await get_completed_phases(session, scan_id)
    skipped_by_profile = skipped_phases_for_options(options)
    # R11 — profile-driven phase selection from the frozen ResolvedScanProfile
    # (light/deep too, not just quick). Opt-in; union with the quick allow-list.
    if settings.profile_checkpoint_enabled:
        try:
            from src.orchestration.checkpoint_persistence import profile_skipped_phases

            profile_skips = profile_skipped_phases(options)
            if profile_skips:
                skipped_by_profile = frozenset(skipped_by_profile) | profile_skips
        except Exception as _pp_exc:  # noqa: BLE001 — never break resume detection
            logger.debug("profile_phase_plan_failed", extra={"error": str(_pp_exc)})
    resume_plan = compute_resume_plan(
        completed_phases,
        skipped_by_profile=skipped_by_profile,
    )

    if completed_phases:
        logger.info(
            "Resuming scan %s: completed phases=%s",
            scan_id,
            [p.value for p in completed_phases],
        )
        for restored_phase in completed_phases:
            restored = await restore_phase_context(session, scan_id, restored_phase)
            if restored is None:
                continue
            if restored_phase == ScanPhase.SOURCE_ANALYSIS:
                try:
                    ctx.source_out = SourceAnalysisOutput.model_validate(restored)
                except Exception as _val_exc:
                    logger.warning(
                        "restore_source_analysis_failed",
                        extra={"scan_id": scan_id, "error": str(_val_exc)},
                    )
            elif restored_phase == ScanPhase.RECON:
                try:
                    ctx.recon_out = ReconOutput.model_validate(restored)
                except Exception as _val_exc:
                    logger.warning(
                        "restore_recon_failed",
                        extra={"scan_id": scan_id, "error": str(_val_exc)},
                    )
            elif restored_phase == ScanPhase.QUICK_FUZZ:
                try:
                    ctx.quick_fuzz_out = QuickFuzzOutput.model_validate(restored)
                except Exception as _val_exc:
                    logger.warning(
                        "restore_quick_fuzz_failed",
                        extra={"scan_id": scan_id, "error": str(_val_exc)},
                    )
            elif restored_phase == ScanPhase.THREAT_MODELING:
                try:
                    ctx.threat_out = ThreatModelOutput.model_validate(restored)
                except Exception as _val_exc:
                    logger.warning(
                        "restore_threat_modeling_failed",
                        extra={"scan_id": scan_id, "error": str(_val_exc)},
                    )
            elif restored_phase == ScanPhase.VULN_ANALYSIS:
                try:
                    ctx.vuln_out = VulnAnalysisOutput.model_validate(restored)
                except Exception as _val_exc:
                    logger.warning(
                        "restore_vuln_analysis_failed",
                        extra={"scan_id": scan_id, "error": str(_val_exc)},
                    )
            elif restored_phase == ScanPhase.EXPLOITATION:
                try:
                    ctx.exploit_out = ExploitationOutput.model_validate(restored)
                except Exception as _val_exc:
                    logger.warning(
                        "restore_exploitation_failed",
                        extra={"scan_id": scan_id, "error": str(_val_exc)},
                    )
            elif restored_phase == ScanPhase.POST_EXPLOITATION:
                try:
                    ctx.post_out = PostExploitationOutput.model_validate(restored)
                except Exception as _val_exc:
                    logger.warning(
                        "restore_post_exploitation_failed",
                        extra={"scan_id": scan_id, "error": str(_val_exc)},
                    )

    freeze_scan_scope_kwargs: dict[str, Any] = {}
    if options:
        freeze_scan_scope_kwargs["vuln_classes"] = options.get("vuln_classes")
        freeze_scan_scope_kwargs["exploit_enabled"] = options.get("exploit_enabled", True)
    try:
        await freeze_scan_scope(
            session,
            scan_id,
            target_url=target,
            **{k: v for k, v in freeze_scan_scope_kwargs.items() if v is not None},
        )
    except Exception as _scope_exc:
        # Non-fatal: scope may already be frozen or the row may be absent on
        # resume. Kept non-blocking to preserve resume behaviour, but logged
        # with the exception type so a genuine scope-freeze regression is
        # visible instead of being swallowed silently.
        logger.warning(
            "freeze_scan_scope_failed",
            extra={
                "scan_id": scan_id,
                "exception_type": type(_scope_exc).__name__,
                "error": str(_scope_exc),
            },
        )

    return resume_plan, ctx


# ---------------------------------------------------------------------------
# Extracted phase input builder
# ---------------------------------------------------------------------------


async def _build_phase_input(
    phase: ScanPhase,
    ctx: ScanContext,
    options: dict | None,
    target: str,
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    episodic_memory: Any | None,
) -> dict:
    """Build input_data for a phase from prior outputs, persist to DB, upload snapshots."""
    input_data: dict[str, Any] = {}

    if phase == ScanPhase.SOURCE_ANALYSIS:
        repo_path = options.get("repo_path") if options else None
        repo_url = options.get("repo_url") if options else None
        input_data = {
            "target": target,
            "repo_path": repo_path,
            "repo_url": repo_url,
            "options": options,
        }
    elif phase == ScanPhase.RECON:
        input_data = {
            "target": target,
            "options": options,
            "source_analysis": (
                ctx.source_out.model_dump()
                if ctx.source_out and not ctx.source_out.skipped
                else None
            ),
        }
    elif phase == ScanPhase.QUICK_FUZZ:
        input_data = {
            "target": target,
            "recon_output": ctx.recon_out.model_dump() if ctx.recon_out else None,
            "options": options,
        }
    elif phase == ScanPhase.THREAT_MODELING:
        input_data = {
            "assets": ctx.recon_out.assets if ctx.recon_out else [],
            "source_analysis": (
                ctx.source_out.model_dump()
                if ctx.source_out and not ctx.source_out.skipped
                else None
            ),
            "quick_fuzz_findings": ctx.quick_fuzz_out.findings if ctx.quick_fuzz_out else [],
            "quick_fuzz_candidates": ctx.quick_fuzz_out.candidates if ctx.quick_fuzz_out else [],
        }
    elif phase == ScanPhase.VULN_ANALYSIS:
        input_data = {
            "threat_model": ctx.threat_out.threat_model if ctx.threat_out else {},
            "assets": ctx.recon_out.assets if ctx.recon_out else [],
        }
        if ctx.quick_fuzz_out and ctx.quick_fuzz_out.candidates:
            input_data["quick_fuzz_candidates"] = ctx.quick_fuzz_out.candidates
        if ctx.source_out and not ctx.source_out.skipped:
            try:
                input_data["source_analysis"] = ctx.source_out.model_dump()
            except Exception as _sa_exc:
                logger.warning(
                    "source_analysis_data_failed",
                    extra={"scan_id": scan_id, "error": str(_sa_exc)},
                )
        if episodic_memory is not None:
            try:
                _mem_ctx = episodic_memory.build_context_prompt(
                    f"vuln_analysis {target}", max_entries=3
                )
                input_data["memory_context"] = _mem_ctx
            except Exception as _mem_exc:
                logger.warning(
                    "episodic_memory_recall_failed",
                    extra={"scan_id": scan_id, "error": str(_mem_exc)},
                )
    elif phase == ScanPhase.EXPLOITATION:
        input_data = {
            "findings": ctx.vuln_out.findings if ctx.vuln_out else [],
            "auth_config": None,
        }
    elif phase == ScanPhase.POST_EXPLOITATION:
        input_data = {
            "exploits": ctx.exploit_out.exploits if ctx.exploit_out else [],
            "evidence": ctx.exploit_out.evidence if ctx.exploit_out else [],
            "evidence_tiers": (
                {
                    k: int(v) if hasattr(v, "__int__") else v
                    for k, v in (ctx.exploit_out.evidence_tiers or {}).items()
                }
                if ctx.exploit_out
                else {}
            ),
        }
    elif phase == ScanPhase.REPORTING:
        input_data = {
            "target": target,
            "recon": ctx.recon_out.model_dump() if ctx.recon_out else None,
            "threat_model": ctx.threat_out.model_dump() if ctx.threat_out else None,
            "vuln_analysis": ctx.vuln_out.model_dump() if ctx.vuln_out else None,
            "exploitation": ctx.exploit_out.model_dump() if ctx.exploit_out else None,
            "post_exploitation": ctx.post_out.model_dump() if ctx.post_out else None,
            "scope_config": None,
            "source_analysis": ctx.source_out.model_dump() if ctx.source_out else None,
            "quick_fuzz": ctx.quick_fuzz_out.model_dump() if ctx.quick_fuzz_out else None,
        }

    phase_str = phase.value
    await _persist_phase_input(session, tenant_id, scan_id, phase_str, input_data)

    if phase == ScanPhase.RECON:
        await _upload_raw_phase_snapshot(tenant_id, scan_id, "recon", "phase_input", input_data)
    elif phase == ScanPhase.QUICK_FUZZ:
        await _upload_raw_phase_snapshot(
            tenant_id, scan_id, "quick_fuzz", "phase_input", input_data
        )
    elif phase == ScanPhase.VULN_ANALYSIS:
        await _upload_raw_phase_snapshot(
            tenant_id, scan_id, "vuln_analysis", "phase_input", input_data
        )
    elif phase == ScanPhase.POST_EXPLOITATION:
        await _upload_raw_phase_snapshot(
            tenant_id, scan_id, "post_exploitation", "phase_input", input_data
        )

    return input_data


# ---------------------------------------------------------------------------
# Extracted single-phase execution + dispatch
# ---------------------------------------------------------------------------


async def _execute_phase(
    phase: ScanPhase,
    ctx: ScanContext,
    input_data: dict,
    subsystems: dict[str, Any],  # noqa: ARG001 - retained for signature/API compatibility
    session: AsyncSession,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
    step: ScanStep,
    progress: int,
    heartbeat_task: asyncio.Task,
    order_index: int,
    cost_tracker: Any | None,
    event_bus: Any | None,
    auth_config_obj: Any | None,
    scope_context: dict[str, Any] | None,
) -> dict:
    """Execute a single scan phase handler. Returns output_data dict. Updates ctx in-place."""
    phase_str = phase.value

    # Pre-phase: record step, events, update status
    await _record_step(session, tenant_id, scan_id, phase, "running", order_index)
    await _record_event(
        session,
        tenant_id,
        scan_id,
        "phase_start",
        phase_str,
        progress,
        message=f"Starting {phase_str}",
    )
    if event_bus is not None:
        try:
            event_bus.publish(
                _ScanEvent(
                    event_type="phase_start",
                    scan_id=scan_id,
                    tenant_id=tenant_id,
                    phase=phase_str,
                    progress=progress,
                    message=f"Starting {phase_str}",
                )
            )
        except Exception as _eb_exc:
            logger.warning(
                "event_bus_publish_phase_start_failed",
                extra={"scan_id": scan_id, "error": str(_eb_exc)},
            )
    await _record_event(
        session,
        tenant_id,
        scan_id,
        "progress",
        phase_str,
        progress,
        message=f"Progress {progress}%",
    )
    await _update_scan_phase_status(session, scan_id, phase_str, "running", progress)
    await session.commit()

    logger.info(
        "Phase started",
        extra={"event_type": "phase_start", "phase": phase_str, "scan_id": scan_id},
    )

    # --- Phase dispatch ---
    try:
        with (
            trace_phase(scan_id, phase_str),
            llm_telemetry_scope(tenant_id=tenant_id, scan_id=scan_id, phase=phase_str),
        ):
            output_data = await _dispatch_phase_handler(
                phase=phase,
                ctx=ctx,
                input_data=input_data,
                scan_id=scan_id,
                tenant_id=tenant_id,
                target=target,
                options=options,
                session=session,
                progress=progress,
                phase_str=phase_str,
                cost_tracker=cost_tracker,
                auth_config_obj=auth_config_obj,
                scope_context=scope_context,
            )
    except Exception as exc:
        heartbeat_task.cancel()
        with suppress(asyncio.CancelledError):
            await heartbeat_task
        await session.execute(
            update(ScanStep).where(cast(ScanStep.id, String) == step.id).values(status="failed")
        )
        logger.error(
            "Phase handler failed",
            extra={
                "event_type": "phase_error",
                "phase": phase_str,
                "scan_id": scan_id,
                "exception_type": type(exc).__name__,
            },
            exc_info=True,
        )
        err_message = "Phase failed"
        err_data: dict[str, str] = {"code": "phase_error"}
        if isinstance(exc, RuntimeError):
            etext = str(exc)
            if etext.startswith("LLM provider required"):
                err_message = etext
                err_data = {"code": "llm_required"}
        await _record_event(
            session,
            tenant_id,
            scan_id,
            "error",
            phase_str,
            progress,
            message=err_message,
            data=err_data,
        )
        # Persist any tool-run + evidence provenance buffered before the failure.
        # Never fail the phase on a flush error, but surface it (R-5.3.4 / stage 4):
        # the old silent ``suppress(Exception)`` hid lost provenance/evidence.
        try:
            await flush_tool_runs(session, tenant_id, scan_id)
        except Exception as _flush_exc:
            logger.warning(
                "tool_runs_flush_failed",
                extra={
                    "event": "argus.tool_run.flush_failed",
                    "scan_id": scan_id,
                    "phase": phase_str,
                    "error_type": type(_flush_exc).__name__,
                },
            )
        await _update_scan_phase_status(session, scan_id, phase_str, "failed", progress)
        await session.commit()
        raise

    # Persist buffered ToolRun + evidence provenance within this phase's
    # transaction; the caller commits downstream. Never fail a completed phase on
    # a flush error, but surface it (R-5.3.4 / stage 4) instead of suppressing.
    try:
        await flush_tool_runs(session, tenant_id, scan_id)
    except Exception as _flush_exc:
        logger.warning(
            "tool_runs_flush_failed",
            extra={
                "event": "argus.tool_run.flush_failed",
                "scan_id": scan_id,
                "phase": phase_str,
                "error_type": type(_flush_exc).__name__,
            },
        )

    return output_data


async def _dispatch_phase_source_analysis(
    ctx: ScanContext,
    *,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
) -> dict:
    """Handle the SOURCE_ANALYSIS phase (extracted from _dispatch_phase_handler)."""
    try:
        source_out = await run_source_analysis(
            target=target,
            options=options or {},
            tenant_id=tenant_id,
            scan_id=scan_id,
        )
    except ImportError:
        logger.warning("source_analysis handler unavailable, skipping")
        source_out = SourceAnalysisOutput(
            skipped=True, summary="Source analysis handler not available"
        )
    except Exception as sa_exc:
        logger.warning("source_analysis failed: %s", sa_exc)
        source_out = SourceAnalysisOutput(skipped=True, summary=f"Source analysis error: {sa_exc}")
    ctx.source_out = source_out

    if source_out and not source_out.skipped:
        try:
            _sa_dict = source_out.model_dump() if hasattr(source_out, "model_dump") else {}
            _code_files = _sa_dict.get("code_files", []) or []
            _binary_types = []
            for _cf in _code_files:
                _path = str(_cf.get("path", _cf)) if isinstance(_cf, dict) else str(_cf)
                _btype = detect_binary_type(_path)
                if _btype != "unknown":
                    _binary_types.append({"file": _path, "type": _btype})
            if _binary_types:
                logger.info(
                    "binary_analysis_detected",
                    extra={"scan_id": scan_id, "binaries": len(_binary_types)},
                )
            if _binary_types and options.get("binary_analysis_enabled", True):
                _ba_max = min(len(_binary_types), 3)
                for _bi in _binary_types[:_ba_max]:
                    try:
                        _ba_req = BinaryAnalysisRequest(
                            binary_path=_bi["file"],
                            analysis_type="full",
                            architecture=_bi["type"],
                            scan_id=scan_id or "",
                        )
                        _ba_result = await run_binary_analysis(
                            _ba_req, use_sandbox=bool(settings.sandbox_enabled)
                        )
                        if _ba_result and _ba_result.vulnerabilities:
                            for _bv in _ba_result.vulnerabilities:
                                _sa_dict.setdefault("binary_findings", []).append(
                                    {
                                        "title": f"Binary: {_bv.vuln_type} in {_bi['file']}",
                                        "severity": _bv.severity,
                                        "description": _bv.description,
                                        "source": "binary_analysis",
                                        "cwe": "",
                                        # Binary analysis yields an artifact (the
                                        # analysis) but no raw network exchange, so
                                        # the honest tier is SUSPECTED — via the enum,
                                        # not a magic number (R-5.1.2 arbiter rule).
                                        "evidence_tier": int(EvidenceTier.SUSPECTED),
                                    }
                                )
                            logger.info(
                                "binary_analysis_vulns_found",
                                extra={
                                    "scan_id": scan_id,
                                    "file": _bi["file"],
                                    "vulns": len(_ba_result.vulnerabilities),
                                },
                            )
                        elif _ba_result and _ba_result.strings:
                            logger.info(
                                "binary_analysis_strings_extracted",
                                extra={
                                    "scan_id": scan_id,
                                    "file": _bi["file"],
                                    "strings": len(_ba_result.strings),
                                },
                            )
                        else:
                            logger.info(
                                "binary_analysis_no_results",
                                extra={"scan_id": scan_id, "file": _bi["file"]},
                            )
                    except Exception as _ba_run_exc:
                        logger.warning(
                            "binary_analysis_run_failed",
                            extra={
                                "scan_id": scan_id,
                                "file": _bi["file"],
                                "error": str(_ba_run_exc),
                            },
                        )
        except Exception as _ba_exc:
            logger.warning(
                "binary_analysis_failed",
                extra={"scan_id": scan_id, "error": str(_ba_exc)},
            )
    output_data = source_out.model_dump()
    return output_data


async def _dispatch_phase_recon(
    ctx: ScanContext,
    *,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
) -> dict:
    """Handle the RECON phase (extracted from _dispatch_phase_handler)."""
    record_tool_run("recon")
    _recon_cfg = build_recon_runtime_config(options)
    logger.debug(
        "recon_step_registry_preview",
        extra={
            "event": "recon_step_registry_preview",
            "scan_id": scan_id,
            "mode": _recon_cfg.mode,
            "steps": [s.value for s in plan_recon_steps(_recon_cfg)],
        },
    )
    recon_out = await run_recon(
        target,
        options,
        tenant_id=tenant_id,
        scan_id=scan_id,
        source_analysis=ctx.source_out,
    )
    ctx.recon_out = recon_out
    # T1 — Dark Web Monitoring sweep over the domain + its emails (async, gated,
    # best-effort; never blocks or breaks the RECON phase).
    try:
        from src.intel.dark_web.triggers import trigger_recon_sweep

        trigger_recon_sweep(
            scan_id=scan_id,
            tenant_id=tenant_id,
            target=target,
            options=options,
            recon_out=recon_out,
        )
    except Exception:  # noqa: BLE001 - defence in depth; trigger is already fail-safe
        logger.debug("darkweb_t1_dispatch_noop", extra={"scan_id": scan_id})
    # Persist the Stage-1 recon artifacts (recon_results.json / tech_profile.json /
    # anomalies_structured.json) so the report data collector can read them and the
    # Target Intelligence (WHOIS/DNS/ASN/email-auth), technology-profile and
    # anomalies report sections populate. recon_out.tool_results is model-excluded
    # (never reaches phase_outputs), so this must run here while it is in memory.
    # Best-effort: an artifact hiccup must never fail the RECON phase.
    try:
        from src.orchestration.handlers import (
            build_stage1_anomalies,
            build_stage1_recon_results,
            build_stage1_subdomain_tests,
            build_stage1_tech_profile,
        )
        from src.recon.stage1_storage import upload_stage1_json_objects

        _domain = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        upload_stage1_json_objects(
            scan_id,
            {
                "recon_results.json": build_stage1_recon_results(_domain, recon_out),
                "tech_profile.json": build_stage1_tech_profile(recon_out),
                "anomalies_structured.json": build_stage1_anomalies(recon_out),
                # REAL-VAL-07 / F7-E2b — per-subdomain web-probe results (host → headers);
                # the report reads this back as the "web-tested" signal.
                "security_headers_subdomains.json": build_stage1_subdomain_tests(recon_out),
            },
        )
    except Exception:  # noqa: BLE001 - artifact persistence must never break the scan
        logger.warning("stage1_persist_failed", extra={"scan_id": scan_id})
    output_data = recon_out.model_dump()
    return output_data


async def _dispatch_phase_quick_fuzz(
    ctx: ScanContext,
    *,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
) -> dict:
    """Handle the QUICK_FUZZ phase (extracted from _dispatch_phase_handler)."""
    record_tool_run("quick_fuzz")
    quick_fuzz_out = await run_quick_fuzz(
        target,
        recon_output=ctx.recon_out.model_dump() if ctx.recon_out else None,
        options=options,
        tenant_id=tenant_id,
        scan_id=scan_id,
    )
    ctx.quick_fuzz_out = quick_fuzz_out
    output_data = quick_fuzz_out.model_dump()
    return output_data


async def _dispatch_phase_threat_modeling(
    ctx: ScanContext,
    *,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
) -> dict:
    """Handle the THREAT_MODELING phase (extracted from _dispatch_phase_handler)."""
    record_tool_run("threat_modeling")
    assets = ctx.recon_out.assets if ctx.recon_out else []
    threat_out = await run_threat_modeling(
        assets,
        subdomains=ctx.recon_out.subdomains if ctx.recon_out else None,
        ports=ctx.recon_out.ports if ctx.recon_out else None,
        target=target,
        scan_id=scan_id,
        tenant_id=tenant_id,
        scan_options=options,
        source_analysis=ctx.source_out,
        quick_fuzz_findings=ctx.quick_fuzz_out.findings if ctx.quick_fuzz_out else None,
    )
    ctx.threat_out = threat_out
    output_data = threat_out.model_dump()
    return output_data


async def _dispatch_phase_vuln_analysis(
    ctx: ScanContext,
    *,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
) -> dict:
    """Handle the VULN_ANALYSIS phase (extracted from _dispatch_phase_handler)."""
    record_tool_run("vuln_analysis")
    tm = ctx.threat_out.threat_model if ctx.threat_out else {}
    assets = ctx.recon_out.assets if ctx.recon_out else []
    vuln_out = await run_vuln_analysis(
        tm,
        assets,
        target=target,
        tenant_id=tenant_id,
        scan_id=scan_id,
        scan_options=options,
        recon_context=ctx.recon_out.tool_results if ctx.recon_out else None,
        source_analysis=ctx.source_out,
        quick_fuzz_candidates=ctx.quick_fuzz_out.candidates if ctx.quick_fuzz_out else None,
        attack_surface=ctx.recon_out.attack_surface if ctx.recon_out else None,
    )
    ctx.vuln_out = vuln_out
    # T2 — per-finding Dark Web Monitoring correlation (async, gated, best-effort).
    # It only links observations into Finding.provenance; it never changes a
    # finding's evidence_tier / confidence / verdict.
    try:
        from src.intel.dark_web.triggers import trigger_finding_correlation

        trigger_finding_correlation(
            scan_id=scan_id,
            tenant_id=tenant_id,
            target=target,
            options=options,
            vuln_out=vuln_out,
        )
    except Exception:  # noqa: BLE001 - defence in depth; trigger is already fail-safe
        logger.debug("darkweb_t2_dispatch_noop", extra={"scan_id": scan_id})
    output_data = vuln_out.model_dump()
    return output_data


async def _dispatch_phase_exploitation(
    ctx: ScanContext,
    *,
    phase: ScanPhase,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
    session: AsyncSession,
    progress: int,
    phase_str: str,
) -> dict:
    """Handle the EXPLOITATION phase (extracted from _dispatch_phase_handler)."""
    if is_quick_execution(options):
        payload = skipped_phase_payload(phase)
        ctx.exploit_out = ExploitationOutput(exploits=[], evidence=[])
        return payload
    findings = ctx.vuln_out.findings if ctx.vuln_out else []

    # Block 1.4: whether the queue holds at least one actionable (exploitable,
    # non-informational) hypothesis. Informational hardening findings (TLS,
    # security headers, rate-limiting) map to vuln_class=None and are NOT
    # actionable — if that is all we have, exploitation is honestly skipped.
    _has_actionable_hypotheses = False
    _queue_built = False

    try:
        exploitation_queue = ExploitationQueue.from_vuln_analysis_output(
            target=target or "",
            findings=findings,
            scan_id=scan_id or "",
        )
        for _hyp_dict in ctx.vuln_out.hypotheses or []:
            try:
                _hyp = ExploitHypothesis(
                    finding_id=str(_hyp_dict.get("finding_id") or _hyp_dict.get("id") or ""),
                    vuln_type=_hyp_dict.get("vuln_type", "unknown"),
                    location=_hyp_dict.get("location", "unknown"),
                    method=_hyp_dict.get("method", "GET"),
                    parameter=_hyp_dict.get("parameter", ""),
                    evidence=_hyp_dict.get("evidence", ""),
                    suggested_payload=_hyp_dict.get("suggested_payload", ""),
                    confidence=float(_hyp_dict.get("confidence", 0.5)),
                    source_phase=f"vuln_agent_{_hyp_dict.get('source_domain', 'unknown')}",
                )
                exploitation_queue.hypotheses.append(_hyp)
            except Exception as _hyp_exc:
                logger.warning(
                    "exploit_hypothesis_append_failed",
                    extra={"scan_id": scan_id, "error": str(_hyp_exc)},
                )
        # G4: consume VA-produced structured exploitation_queues (not just
        # findings + hypotheses dicts) so typed exploit intents reach the
        # exploitation phase.
        _vq = getattr(ctx.vuln_out, "exploitation_queues", None)
        if isinstance(_vq, dict) and _vq:
            try:
                _merged = exploitation_queue.extend_from_queues(_vq.values())
                if _merged:
                    logger.info(
                        "exploitation_queues_consumed",
                        extra={"scan_id": scan_id, "merged_hypotheses": _merged},
                    )
            except Exception as _vq_exc:
                logger.warning(
                    "exploitation_queues_merge_failed",
                    extra={"scan_id": scan_id, "error": str(_vq_exc)},
                )
        _has_actionable_hypotheses = any(
            getattr(h, "vuln_class", None) is not None for h in exploitation_queue.hypotheses
        )
        _queue_built = True
        # §A3/§A7: optional LIVE reconciliation — fold reconcile()'s deduped,
        # priority-ordered candidates (N-way scanner agreement raises priority
        # where ≥2 streams agree on {class, endpoint}) into the queue. Flag OFF by
        # default, so the legacy path is byte-for-byte unchanged until opt-in.
        if settings.reconciliation_exploitation_wiring_enabled:
            try:
                from src.orchestration.reconciliation import enrich_exploitation_queue

                _sast_rows: list = []
                if ctx.source_out is not None and not getattr(ctx.source_out, "skipped", False):
                    _src_findings = getattr(ctx.source_out, "findings", None)
                    if isinstance(_src_findings, list):
                        _sast_rows = _src_findings
                _merged_rec = enrich_exploitation_queue(
                    exploitation_queue,
                    findings=findings,
                    sast_findings=_sast_rows,
                    target=target or "",
                    scan_id=scan_id or "",
                )
                if _merged_rec:
                    _has_actionable_hypotheses = any(
                        getattr(h, "vuln_class", None) is not None
                        for h in exploitation_queue.hypotheses
                    )
                    logger.info(
                        "reconciliation_wired",
                        extra={"scan_id": scan_id, "merged_hypotheses": _merged_rec},
                    )
            except Exception as _rec_exc:
                logger.warning(
                    "reconciliation_wiring_failed",
                    extra={"scan_id": scan_id, "error": str(_rec_exc)},
                )
        structured_findings = exploitation_queue.to_exploitation_input()
        logger.info(
            "ExploitationQueue: %d hypotheses (%s actionable) for %s",
            len(exploitation_queue.hypotheses),
            "some" if _has_actionable_hypotheses else "none",
            scan_id,
        )
    except Exception as eq_exc:
        logger.warning(
            "ExploitationQueue build failed, using raw findings: %s",
            eq_exc,
            extra={"scan_id": scan_id},
        )
        structured_findings = None

    # Block 1.4 honest outcome: when the queue was built successfully but holds
    # no actionable hypothesis, exploitation does not pretend to run — it
    # records an explicit skipped status instead of emitting evidence=0.
    if _queue_built and not _has_actionable_hypotheses:
        logger.info(
            "exploitation_skipped_no_actionable_hypotheses",
            extra={"scan_id": scan_id},
        )
        ctx.exploit_out = ExploitationOutput(
            exploits=[],
            evidence=[],
            status="skipped: no actionable hypotheses",
        )
        await _record_event(
            session,
            tenant_id,
            scan_id,
            "progress",
            phase_str,
            progress,
            message="Exploitation skipped: no actionable hypotheses",
            data={"status": "skipped_no_actionable_hypotheses"},
        )
        await session.commit()
        return ctx.exploit_out.model_dump()

    try:
        auth_cfg = TargetConfig.from_scan_options(options) if options else None
    except Exception as _auth_exc:
        logger.warning(
            "exploit_auth_config_load_failed",
            extra={"scan_id": scan_id, "error": str(_auth_exc)},
        )
        auth_cfg = None

    if not is_quick_execution(options):
        maybe_run_aggressive_exploit_tools(
            findings,
            tenant_id,
            scan_id,
            target,
            scan_approval_flags=_scan_approval_flags_from_options(options),
            scan_options=options,
        )
    await _record_event(
        session,
        tenant_id,
        scan_id,
        "tool_run",
        phase_str,
        progress,
        message=f"Running {ExploitationSubPhase.EXPLOIT_ATTEMPT.value}",
        data={"tool": ExploitationSubPhase.EXPLOIT_ATTEMPT.value},
    )
    record_tool_run(ExploitationSubPhase.EXPLOIT_ATTEMPT.value)
    await session.commit()

    _ewp = None
    if options and options.get("ephemeral_workers"):
        try:
            _ewp = EphemeralWorkerPool(max_containers=options.get("max_ephemeral_containers", 5))
            logger.info(
                "ephemeral_worker_pool_active",
                extra={"scan_id": scan_id, "max": _ewp._max_containers},
            )
        except Exception as _ewp_exc:
            logger.warning(
                "ephemeral_worker_pool_init_failed: %s",
                _ewp_exc,
                extra={"scan_id": scan_id},
            )

    _auth_config_dict = None
    try:
        if auth_cfg and hasattr(auth_cfg, "model_dump"):
            _auth_config_dict = auth_cfg.model_dump()
        elif auth_cfg and isinstance(auth_cfg, dict):
            _auth_config_dict = auth_cfg
    except Exception as _ad_exc:
        logger.warning(
            "exploit_auth_config_dump_failed",
            extra={"scan_id": scan_id, "error": str(_ad_exc)},
        )

    _exploitation_findings = findings
    try:
        if structured_findings and isinstance(structured_findings, dict):
            _exploitation_findings = structured_findings.get("findings", findings)
            logger.info(
                "Using structured_findings from ExploitationQueue (%d hypotheses)",
                len(_exploitation_findings),
                extra={"scan_id": scan_id},
            )
    except Exception as _sf_exc:
        logger.warning(
            "structured_findings_extract_failed",
            extra={"scan_id": scan_id, "error": str(_sf_exc)},
        )

    attempt_out = await run_exploit_attempt(
        _exploitation_findings,
        scan_id=scan_id,
        target=target,
        tenant_id=tenant_id,
        auth_config=_auth_config_dict,
        execution_mode=extract_execution_mode(options if isinstance(options, dict) else None).value,
        scan_options=options if isinstance(options, dict) else None,
    )
    await _record_event(
        session,
        tenant_id,
        scan_id,
        "progress",
        phase_str,
        progress,
        message=f"Completed {ExploitationSubPhase.EXPLOIT_ATTEMPT.value}",
        data={"tool": ExploitationSubPhase.EXPLOIT_ATTEMPT.value},
    )
    await _record_event(
        session,
        tenant_id,
        scan_id,
        "tool_run",
        phase_str,
        progress,
        message=f"Running {ExploitationSubPhase.EXPLOIT_VERIFY.value}",
        data={"tool": ExploitationSubPhase.EXPLOIT_VERIFY.value},
    )
    record_tool_run(ExploitationSubPhase.EXPLOIT_VERIFY.value)
    await session.commit()
    exploit_out = await run_exploit_verify(attempt_out)

    try:
        _microvm = ExploitVerificationMicroVM()
        for _cand in exploit_out.exploits or []:
            if str(_cand.get("severity", "")).lower() in ("critical", "high"):
                try:
                    _vr = VerificationRequest(
                        exploit_payload=str(
                            _cand.get("poc_curl", _cand.get("exploit_payload", ""))
                        ),
                        exploit_type=str(_cand.get("vuln_type", "general")),
                        finding_id=str(_cand.get("finding_id", "")),
                        scan_id=scan_id,
                    )
                    _vresult = await _microvm.verify(_vr)
                    if _vresult.verified:
                        _cand["microvm_verified"] = True
                        _cand["microvm_artifact"] = _vresult.artifact_content[:2000]
                except Exception as _vm_cand_exc:
                    logger.warning(
                        "microvm_verify_cand_failed",
                        extra={"scan_id": scan_id, "error": str(_vm_cand_exc)},
                    )
    except Exception as _vm_exc:
        logger.warning(
            "microvm_verification_failed",
            extra={"scan_id": scan_id, "error": str(_vm_exc)},
        )

    if _ewp is not None:
        try:
            for _ecand in (exploit_out.exploits or [])[:3]:
                if str(_ecand.get("severity", "")).lower() in ("critical", "high"):
                    _container_id = await _ewp.acquire(
                        f"exploit-{scan_id[:12]}-{_ecand.get('finding_id', 'unk')[:8]}",
                    )
                    if _container_id:
                        logger.info(
                            "ephemeral_worker_acquired",
                            extra={
                                "scan_id": scan_id,
                                "container": _container_id,
                                "finding": str(_ecand.get("finding_id", "")),
                            },
                        )
                        try:
                            _artifacts = await _ewp.collect_artifacts(
                                _container_id,
                                scan_id,
                                "exploit_verify",
                                str(_ecand.get("finding_id", "")),
                            )
                            if _artifacts:
                                _ecand["ephemeral_artifacts"] = _artifacts
                        except Exception as _ewp_coll_exc:
                            logger.warning(
                                "ephemeral_collect_artifacts_failed",
                                extra={
                                    "scan_id": scan_id,
                                    "error": str(_ewp_coll_exc),
                                },
                            )
                        finally:
                            await _ewp.release(_container_id)
        except Exception as _ewp_dispatch_exc:
            logger.warning(
                "ephemeral_worker_dispatch_failed: %s",
                _ewp_dispatch_exc,
                extra={"scan_id": scan_id},
            )
        try:
            await _ewp.prune_stale()
            logger.info(
                "ephemeral_worker_pool_cleanup",
                extra={"scan_id": scan_id, "active": _ewp.active_count},
            )
        except Exception as _ewp_clean_exc:
            logger.warning(
                "ephemeral_cleanup_failed: %s",
                _ewp_clean_exc,
                extra={"scan_id": scan_id},
            )

    try:
        _wm_secret = (
            options.get("watermark_secret", "argus-default-wm-key")
            if options
            else "argus-default-wm-key"
        )
        for _exploit in exploit_out.exploits or []:
            _poc = _exploit.get("poc_curl", _exploit.get("poc", ""))
            if _poc and not _poc.startswith("# ARGUS-WM"):
                _exploit["poc_curl"] = stamp_payload(
                    _poc,
                    scan_id=scan_id,
                    tenant_id=tenant_id,
                    secret_key=_wm_secret,
                )
    except Exception as _wm_exc:
        logger.warning(
            "poc_watermarking_failed",
            extra={"scan_id": scan_id, "error": str(_wm_exc)},
        )

    await _record_event(
        session,
        tenant_id,
        scan_id,
        "progress",
        phase_str,
        progress,
        message=f"Completed {ExploitationSubPhase.EXPLOIT_VERIFY.value}",
        data={"tool": ExploitationSubPhase.EXPLOIT_VERIFY.value},
    )
    # Block 1.6 — carry exploitation results back onto the vuln-analysis findings
    # so the PoC / argv / tool-output and the exploit_demonstrated flag persist on
    # the Finding row (state_machine persist reads ctx.vuln_out.findings) and reach
    # every report tier. We set only FACTUAL fields here — that an exploit tool ran
    # and reported success, plus its reproducible evidence. We deliberately do NOT
    # raise evidence_tier from a "verified" status: the tier is the arbiter's
    # artifact-driven verdict (see persist :1000-1002), and promoting it on the
    # model/tool's self-report is exactly the over-claim wave 1 removed.
    try:
        _vuln_findings = (getattr(ctx.vuln_out, "findings", None) or []) if ctx.vuln_out else []
        _find_by_id: dict[str, dict[str, Any]] = {}
        for _vf in _vuln_findings:
            if not isinstance(_vf, dict):
                continue
            _vfid = str(_vf.get("finding_id") or _vf.get("id") or "")
            if _vfid:
                _find_by_id[_vfid] = _vf
        _merged_n = 0
        for _exp in exploit_out.exploits or []:
            if not isinstance(_exp, dict):
                continue
            _f = _find_by_id.get(str(_exp.get("finding_id") or ""))
            if _f is None:
                continue
            _f["exploit_demonstrated"] = True
            if not _f.get("exploit_summary"):
                _f["exploit_summary"] = str(_exp.get("title") or _exp.get("description") or "")[
                    :2000
                ]
            _poc = _f.get("proof_of_concept")
            if not isinstance(_poc, dict):
                _poc = {}
            if not _poc.get("tool"):
                _poc["tool"] = _exp.get("tool") or _exp.get("technique")
            if _exp.get("payload_used") and not _poc.get("payload"):
                _poc["payload"] = _exp.get("payload_used")
            _replay = _exp.get("poc_curl") or _exp.get("exploit_payload")
            if _replay and not _poc.get("replay_command"):
                _poc["replay_command"] = _replay if isinstance(_replay, list) else [str(_replay)]
            if _exp.get("stdout_preview") and not _poc.get("stdout"):
                _poc["stdout"] = str(_exp.get("stdout_preview"))[:2000]
            _f["proof_of_concept"] = _poc
            if _exp.get("payload_attempted") and not _f.get("payload_attempted"):
                _f["payload_attempted"] = _exp.get("payload_attempted")
            if _exp.get("payload_successful") and not _f.get("payload_successful"):
                _f["payload_successful"] = _exp.get("payload_successful")
            _merged_n += 1
        if _merged_n:
            logger.info(
                "exploit_results_merged_onto_findings",
                extra={"scan_id": scan_id, "merged": _merged_n},
            )
    except Exception as _join_exc:  # never fail the phase on a best-effort merge
        logger.warning(
            "exploit_merge_onto_findings_failed",
            extra={"scan_id": scan_id, "error": str(_join_exc)},
        )

    ctx.exploit_out = exploit_out
    output_data = exploit_out.model_dump()
    return output_data


async def _dispatch_phase_post_exploitation(
    ctx: ScanContext,
    *,
    phase: ScanPhase,
    scan_id: str,
    tenant_id: str,
    options: dict,
) -> dict:
    """Handle the POST_EXPLOITATION phase (extracted from _dispatch_phase_handler)."""
    if is_quick_execution(options):
        payload = skipped_phase_payload(phase)
        ctx.post_out = PostExploitationOutput()
        return payload
    exploits = ctx.exploit_out.exploits if ctx.exploit_out else []
    exploit_evidence = ctx.exploit_out.evidence if ctx.exploit_out else []
    # Evidence-tier map (finding_id -> tier) from exploitation evidence so
    # post-exploitation stays grounded in proven exploits (chain link G3).
    evidence_tiers: dict[str, int] = {}
    for _ev in exploit_evidence or []:
        if not isinstance(_ev, dict):
            continue
        _fid = str(_ev.get("finding_id", "") or "")
        _tier = _ev.get("evidence_tier") or _ev.get("tier")
        if _fid and isinstance(_tier, int):
            evidence_tiers[_fid] = max(evidence_tiers.get(_fid, 0), _tier)
    post_out = await run_post_exploitation(
        exploits,
        evidence=exploit_evidence,
        evidence_tiers=evidence_tiers,
        tenant_id=tenant_id,
        scan_id=scan_id,
        scan_options=options,
    )
    ctx.post_out = post_out
    output_data = post_out.model_dump()
    return output_data


async def _dispatch_phase_reporting(
    ctx: ScanContext,
    *,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
    scope_context: dict[str, Any] | None,
) -> dict:
    """Handle the REPORTING phase (extracted from _dispatch_phase_handler)."""
    record_tool_run("reporting")
    report_out = await run_reporting(
        target,
        ctx.recon_out,
        ctx.threat_out,
        ctx.vuln_out,
        ctx.exploit_out,
        ctx.post_out,
        scan_id=scan_id,
        tenant_id=tenant_id,
        scan_options=options,
        scope_config=scope_context,
        source_analysis=ctx.source_out,
        quick_fuzz=ctx.quick_fuzz_out,
    )
    ctx.report_out = report_out
    output_data = report_out.model_dump()
    return output_data


async def _dispatch_phase_handler(
    phase: ScanPhase,
    ctx: ScanContext,
    input_data: dict,  # noqa: ARG001 - retained for signature/API compatibility
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
    session: AsyncSession,
    progress: int,
    phase_str: str,
    cost_tracker: Any | None,  # noqa: ARG001 - retained for signature/API compatibility
    auth_config_obj: Any | None,  # noqa: ARG001 - retained for signature/API compatibility
    scope_context: dict[str, Any] | None,
) -> dict:
    """Dispatch to the appropriate phase handler. Returns output_data dict."""
    if phase == ScanPhase.SOURCE_ANALYSIS:
        return await _dispatch_phase_source_analysis(
            ctx, scan_id=scan_id, tenant_id=tenant_id, target=target, options=options
        )
    elif phase == ScanPhase.RECON:
        return await _dispatch_phase_recon(
            ctx, scan_id=scan_id, tenant_id=tenant_id, target=target, options=options
        )
    elif phase == ScanPhase.QUICK_FUZZ:
        return await _dispatch_phase_quick_fuzz(
            ctx, scan_id=scan_id, tenant_id=tenant_id, target=target, options=options
        )
    elif phase == ScanPhase.THREAT_MODELING:
        return await _dispatch_phase_threat_modeling(
            ctx, scan_id=scan_id, tenant_id=tenant_id, target=target, options=options
        )
    elif phase == ScanPhase.VULN_ANALYSIS:
        return await _dispatch_phase_vuln_analysis(
            ctx, scan_id=scan_id, tenant_id=tenant_id, target=target, options=options
        )
    elif phase == ScanPhase.EXPLOITATION:
        return await _dispatch_phase_exploitation(
            ctx,
            phase=phase,
            scan_id=scan_id,
            tenant_id=tenant_id,
            target=target,
            options=options,
            session=session,
            progress=progress,
            phase_str=phase_str,
        )
    elif phase == ScanPhase.POST_EXPLOITATION:
        return await _dispatch_phase_post_exploitation(
            ctx, phase=phase, scan_id=scan_id, tenant_id=tenant_id, options=options
        )
    elif phase == ScanPhase.REPORTING:
        return await _dispatch_phase_reporting(
            ctx,
            scan_id=scan_id,
            tenant_id=tenant_id,
            target=target,
            options=options,
            scope_context=scope_context,
        )
    else:
        return {}


# ---------------------------------------------------------------------------
# Extracted post-scan finalization
# ---------------------------------------------------------------------------


async def _finalize_scan(
    session: AsyncSession,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
    ctx: ScanContext,
    subsystems: dict[str, Any],
) -> None:
    """Post-scan: episodic memory, evidence chain, re-verification, notifications, report persist."""
    evidence_chain = subsystems.get("evidence_chain")
    episodic_memory = subsystems.get("episodic_memory")
    cost_tracker = subsystems.get("cost_tracker")

    if episodic_memory is not None:
        try:
            for _f in (ctx.vuln_out.findings or []) if ctx.vuln_out else []:
                _eid = f"ep-{scan_id}-{_f.get('finding_id', _f.get('id', ''))}"
                episodic_memory.store(
                    EpisodicEntry(
                        entry_id=_eid,
                        scan_id=scan_id,
                        tenant_id=tenant_id,
                        finding_type=str(_f.get("vuln_type", _f.get("type", ""))),
                        cwe=str(_f.get("cwe", _f.get("cwe_id", ""))),
                        title=str(_f.get("title", _f.get("name", ""))),
                        description=str(_f.get("description", "")),
                        framework="",
                    )
                )
        except Exception as _em_store_exc:
            logger.warning(
                "episodic_memory_store_failed",
                extra={"scan_id": scan_id, "error": str(_em_store_exc)},
            )

    if evidence_chain is not None:
        try:
            _chain_valid = evidence_chain.verify_chain()
            if not _chain_valid:
                logger.warning("evidence_chain_tamper_detected", extra={"scan_id": scan_id})
        except Exception as _ec_verify_exc:
            logger.warning(
                "evidence_chain_verify_failed",
                extra={"scan_id": scan_id, "error": str(_ec_verify_exc)},
            )

    try:
        _rv_tracker = ReVerificationTracker()
        if (
            options
            and options.get("auto_reverify")
            and ctx.exploit_out
            and (ctx.exploit_out.exploits or [])
        ):

            async def _scanner_func(req):
                try:
                    poc_data = {
                        "poc_curl": req.original_payload,
                        "vuln_type": req.original_cwe,
                        "target_url": req.original_endpoint,
                    }
                    verified = await verify_exploit_poc_async(poc_data)
                    return {
                        "vulnerable": verified,
                        "details": f"PoC verification: {'still vulnerable' if verified else 'patched'}",
                    }
                except Exception as _sf_exc:
                    logger.warning(
                        "reverify_scanner_func_failed",
                        extra={
                            "scan_id": scan_id,
                            "exception_type": type(_sf_exc).__name__,
                            "error": str(_sf_exc),
                        },
                    )
                    # Fail safe: an unverifiable PoC is treated as still
                    # vulnerable so a real issue is never silently dropped.
                    # The raw exception is logged above, not returned, to avoid
                    # leaking internals into re-verification details.
                    return {"vulnerable": True, "details": "Verification error"}

            for _rv_exp in (ctx.exploit_out.exploits or [])[:5]:
                if str(_rv_exp.get("severity", "")).lower() in ("critical", "high"):
                    try:
                        _rv_req = ReVerificationRequest(
                            finding_id=str(_rv_exp.get("finding_id", "")),
                            scan_id=scan_id,
                            original_cwe=str(_rv_exp.get("vuln_type", _rv_exp.get("cwe", ""))),
                            original_endpoint=str(_rv_exp.get("target_url", target)),
                            original_payload=str(_rv_exp.get("poc_curl", _rv_exp.get("poc", ""))),
                        )
                        _rv_res = await _rv_tracker.re_verify(_rv_req, scanner_func=_scanner_func)
                        if not _rv_res.still_vulnerable:
                            _rv_exp["re_verified_fixed"] = True
                            logger.info(
                                "re_verification_fixed",
                                extra={
                                    "scan_id": scan_id,
                                    "finding_id": _rv_req.finding_id,
                                },
                            )
                    except Exception as _rv_cand_exc:
                        logger.warning(
                            "re_verification_cand_failed",
                            extra={"scan_id": scan_id, "error": str(_rv_cand_exc)},
                        )
        logger.info("re_verification_tracker_initialized", extra={"scan_id": scan_id})
        if _rv_tracker and _rv_tracker._history:
            try:
                _rv_data = {
                    fid: [
                        {
                            "status": r.status,
                            "still_vulnerable": r.still_vulnerable,
                            "verified_fixed_at": r.verified_fixed_at,
                        }
                        for r in results
                    ]
                    for fid, results in _rv_tracker._history.items()
                }
                if tenant_id and scan_id:
                    _rv_sink = RawPhaseSink(tenant_id, scan_id, "re_verification")
                    await asyncio.to_thread(
                        _rv_sink.upload_text,
                        "re_verification_history",
                        json.dumps(_rv_data, default=str),
                    )
            except Exception as _rv_persist_exc:
                logger.warning(
                    "re_verification_persist_failed",
                    extra={"scan_id": scan_id, "error": str(_rv_persist_exc)},
                )
    except Exception as _rv_exc:
        logger.warning(
            "re_verification_init_failed",
            extra={"scan_id": scan_id, "error": str(_rv_exc)},
        )

    if options and options.get("self_pentest_enabled"):
        try:
            _sp_runner = SelfPentestRunner()
            _sp_result = await _sp_runner.run(scan_id=scan_id)
            if _sp_result.findings:
                logger.warning(
                    "self_pentest_findings",
                    extra={"scan_id": scan_id, "count": len(_sp_result.findings)},
                )
                if evidence_chain is not None:
                    for _spf in _sp_result.findings[:10]:
                        try:
                            evidence_chain.add_finding_link(
                                finding_id=f"self-pentest-{_spf.target}",
                                title=_spf.vulnerability,
                                severity=_spf.severity,
                                # TODO(wave-2) [R-5.1.2]: self-pentest findings carry no
                                # collected EvidenceDTO artifacts yet, so the arbiter cannot
                                # run here. Record the honest INFORMATIONAL floor rather than
                                # a hardcoded tier (was ``evidence_tier=2``, unjustified).
                                evidence_tier=int(EvidenceTier.INFORMATIONAL),
                            )
                        except Exception as _sp_ev_exc:
                            logger.warning(
                                "self_pentest_evidence_link_failed",
                                extra={"scan_id": scan_id, "error": str(_sp_ev_exc)},
                            )
            else:
                logger.info(
                    "self_pentest_clean",
                    extra={
                        "scan_id": scan_id,
                        "targets_scanned": _sp_result.targets_scanned,
                    },
                )
        except Exception as _sp_exc:
            logger.warning(
                "self_pentest_run_failed",
                extra={"scan_id": scan_id, "error": str(_sp_exc)},
            )

    try:
        _ti_guard = TenantIsolationGuard()
        _ti_guard.register_scan_end(tenant_id)
    except Exception as _ti_end_exc:
        logger.warning(
            "tenant_isolation_end_failed",
            extra={"tenant_id": tenant_id, "error": str(_ti_end_exc)},
        )

    if evidence_chain is not None:
        try:
            _chain_data = evidence_chain.to_dict()
            _chain_json = json.dumps(_chain_data, default=str)
            logger.info(
                "evidence_chain_persisted",
                extra={
                    "scan_id": scan_id,
                    "tenant_id": tenant_id,
                    "link_count": evidence_chain.link_count,
                    "chain_intact": _chain_data.get("chain_intact", False),
                },
            )
            if tenant_id and scan_id:
                try:
                    _sink = RawPhaseSink(tenant_id, scan_id, "evidence_chain")
                    await asyncio.to_thread(_sink.upload_text, "evidence_chain", _chain_json)
                except Exception as _chain_sink_exc:
                    logger.warning(
                        "evidence_chain_minio_upload_failed",
                        extra={"scan_id": scan_id, "error": str(_chain_sink_exc)},
                    )
        except Exception as _chain_persist_exc:
            logger.warning(
                "evidence_chain_persist_failed",
                extra={"scan_id": scan_id, "error": str(_chain_persist_exc)},
            )

    if cost_tracker is not None:
        try:
            _cost_summary = cost_tracker.summary()
            logger.info(
                "cost_tracker_summary",
                extra={
                    "scan_id": scan_id,
                    "total_tokens": _cost_summary.get("total_tokens", 0),
                    "total_cost_usd": _cost_summary.get("total_cost_usd", 0),
                    "budget_remaining_usd": _cost_summary.get("budget_remaining_usd", 0),
                    "phases": list(_cost_summary.get("by_phase", {}).keys()),
                },
            )
        except Exception as _cost_log_exc:
            logger.warning(
                "cost_tracker_summary_failed",
                extra={"scan_id": scan_id, "error": str(_cost_log_exc)},
            )

    try:
        unregister_cost_tracker(scan_id)
    except Exception as _unreg_exc:
        logger.warning(
            "unregister_cost_tracker_failed",
            extra={"scan_id": scan_id, "error": str(_unreg_exc)},
        )

    try:
        unregister_scan_ledger(scan_id)
    except Exception as _unreg_led_exc:
        logger.warning(
            "unregister_scan_ledger_failed",
            extra={"scan_id": scan_id, "error": str(_unreg_led_exc)},
        )

    await _persist_report_and_findings(
        session,
        tenant_id,
        scan_id,
        target,
        ctx.report_out,
        ctx.vuln_out,
        ctx.recon_out,
    )
    # Commit Report + Findings + Events FIRST so they are durable independent of
    # the (best-effort) evidence artifacts and the post-scan report bundle. This
    # transaction now holds NO non-transactional side-effects (no MinIO uploads),
    # so a rollback can never orphan objects. Only after findings are durable do
    # we upload artifacts and link Evidence rows — orphan-free by construction.
    await session.commit()
    with suppress(Exception):
        await _materialise_scan_evidence(session, tenant_id, scan_id)

    # Wave 5 (R-9.5): emit the full-pipeline eval metric snapshot for this scan
    # (arbiter confirmed/rejected + structured-parse rates) so the product metrics
    # are observable beyond the Quick comparison report. Off by default; read-only;
    # never fails scan completion.
    if settings.eval_metrics_snapshot:
        with suppress(Exception):
            from src.eval.pipeline_metrics import build_scan_metrics

            _eval_metrics = await build_scan_metrics(session, tenant_id, scan_id)
            if _eval_metrics:
                logger.info(
                    "eval_metrics_snapshot",
                    extra={
                        "event": "eval_metrics_snapshot",
                        "scan_id": scan_id,
                        "metrics": _eval_metrics,
                    },
                )

    # Wave 2 (R-5.6.2): form the evidence-base manifest once all evidence for the
    # scan is materialised — a reproducible root hash over the evidence
    # checksums, linked to a tamper-evident audit event. Best-effort: never fail
    # scan completion on a manifest error.
    try:
        from src.evidence.manifest import build_and_persist_manifest
        from src.policy.audit_db import build_production_audit_logger

        await build_and_persist_manifest(
            session,
            tenant_id=tenant_id,
            scan_id=scan_id,
            audit_logger=build_production_audit_logger(),
        )
        await session.commit()
    except Exception as _manifest_exc:
        logger.warning(
            "evidence_manifest_build_failed",
            extra={
                "event": "argus.evidence.manifest_failed",
                "scan_id": scan_id,
                "error_type": type(_manifest_exc).__name__,
            },
        )

    # Notification dispatch
    try:
        findings_for_notify = (
            list(ctx.vuln_out.findings) if ctx.vuln_out and ctx.vuln_out.findings else []
        )
        _top_sev = "info"
        for _f in findings_for_notify:
            _s = str(_f.get("severity", "")).lower()
            if _s in ("critical", "high", "medium", "low", "info") and (
                (_s == "critical")
                or (_s == "high" and _top_sev != "critical")
                or (_s == "medium" and _top_sev not in ("critical", "high"))
                or (_s == "low" and _top_sev not in ("critical", "high", "medium"))
                or (_s == "info" and _top_sev not in ("critical", "high", "medium", "low"))
            ):
                _top_sev = _s
        _sev_map = {
            "critical": NotificationSeverity.CRITICAL,
            "high": NotificationSeverity.HIGH,
            "medium": NotificationSeverity.MEDIUM,
            "low": NotificationSeverity.LOW,
            "info": NotificationSeverity.INFO,
        }
        _event = NotificationEvent(
            event_type="scan_completed",
            tenant_id=tenant_id,
            scan_id=scan_id,
            target=target,
            severity=_sev_map.get(_top_sev, NotificationSeverity.INFO),
            title=f"Scan completed for {target}",
            message=f"Scan {scan_id} completed. Top severity: {_top_sev}. Findings: {len(findings_for_notify)}.",
            metadata={
                "findings_count": len(findings_for_notify),
                "top_severity": _top_sev,
            },
        )
        _notify_dispatcher = NotificationDispatcher(
            adapters=[DiscordNotifier(), GitHubIssuesNotifier()],
            enabled=True,
        )
        await _notify_dispatcher.dispatch(_event)
    except Exception as _notify_exc:
        logger.warning(
            "scan_notification_dispatch_failed",
            extra={"scan_id": scan_id, "error": str(_notify_exc)},
        )

    # R-02 §5.2: the customer "report ready" email is NO LONGER sent here. Firing at
    # scan completion raced the asynchronous bundle render (enqueued just below), so
    # the link could open an empty page. It now fires from report_pipeline's
    # bundle-completion hook (_send_bundle_email_safe), after every file is stored
    # and the gates have run, with the three document links.
    await _update_scan_phase_status(session, scan_id, "complete", "completed", 100)
    await _record_event(
        session,
        tenant_id,
        scan_id,
        "complete",
        "complete",
        100,
        message="Scan completed",
    )
    post_scan_bundle = await enqueue_generate_all_bundle(
        session,
        tenant_id,
        scan_id,
        list(DEFAULT_GENERATE_ALL_FORMATS),
        set_post_scan_idempotency_flag=True,
    )
    await session.commit()
    if post_scan_bundle:
        b_id, r_ids = post_scan_bundle
        schedule_generate_all_reports_task_safe(tenant_id, scan_id, b_id, r_ids)

    await notify_scan_finished(tenant_id)


# ---------------------------------------------------------------------------
# Refactored main state machine — thin orchestrator
# ---------------------------------------------------------------------------


def _cairn_engine_active(options: dict | None) -> bool:
    """Whether the scan should run on the Cairn engine instead of the 8 phases.

    Requires BOTH ``settings.cairn_enabled`` and ``scan_options.engine == "cairn"``
    (both off by default) — so a normal ``engine=pipeline`` scan is never affected.
    """
    if not getattr(settings, "cairn_enabled", False):
        return False
    from src.orchestration.cairn_phase import cairn_engine_mode

    return cairn_engine_mode(options) == "cairn"


def _cairn_skips_phase(options: dict | None, phase: ScanPhase) -> bool:
    """In Cairn-engine mode the blackboard search replaces every phase but reporting."""
    return _cairn_engine_active(options) and phase is not ScanPhase.REPORTING


async def _ensure_cairn_engine_project(
    session: AsyncSession,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
) -> str | None:
    """Create/find the Cairn project that drives an ``engine=cairn`` scan (best-effort).

    One project per scan; the beat tick (``argus.cairn.tick``) drives it. Returns the
    project id (or ``None`` if the Cairn subsystem is unavailable) so the caller can
    wait for it. Never fails the scan.
    """
    try:
        from sqlalchemy import select as _select

        from src.cairn import graph_service as _cairn_gs
        from src.cairn.models import CairnProject
        from src.db.session import set_session_tenant as _set_tenant
        from src.orchestration.execution_mode_context import extract_execution_mode

        await _set_tenant(session, tenant_id)
        existing = (
            await session.execute(
                _select(CairnProject.id).where(
                    CairnProject.tenant_id == tenant_id, CairnProject.scan_id == scan_id
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing
        mode = extract_execution_mode(options if isinstance(options, dict) else {})
        detail = await _cairn_gs.create_project(
            session,
            tenant_id,
            title=f"scan {scan_id}",
            origin=target,
            goal="Full autonomous penetration test of the target; prove exploitable findings with evidence.",
            scan_id=scan_id,
            execution_mode=getattr(mode, "value", "production"),
        )
        await session.commit()
        logger.info(
            "cairn_engine_project_created",
            extra={"event": "cairn_engine_project_created", "scan_id": scan_id},
        )
        return detail.project.id
    except Exception as exc:  # noqa: BLE001 — Cairn engine must never break a scan
        logger.warning(
            "cairn_engine_project_create_failed",
            extra={
                "event": "cairn_engine_project_create_failed",
                "scan_id": scan_id,
                "error": str(exc),
            },
        )
        return None


async def _run_cairn_engine_wait(
    scan_id: str,
    tenant_id: str,
    project_id: str,
) -> str:
    """Wait for the Cairn project to reach a terminal state, mapping graph→scan progress.

    Uses its own short-lived sessions (the beat tick writes concurrently). On timeout
    the project is stopped so it does not run unbounded. Best-effort: any failure
    returns ``"error"`` and lets the scan proceed to reporting.
    """
    try:
        from src.cairn import graph_service as _cairn_gs
        from src.db.session import (
            create_task_engine_and_session,
        )
        from src.db.session import (
            set_session_tenant as _set_tenant,
        )
        from src.orchestration.cairn_engine import await_cairn_project

        poll = int(getattr(settings, "cairn_tick_interval_sec", 10)) or 10
        deadline = float(getattr(settings, "cairn_explore_timeout_sec", 1800)) or 1800.0
        engine, session_factory = create_task_engine_and_session()
        try:

            async def _get_state() -> tuple[str, int, int]:
                async with session_factory() as s:
                    await _set_tenant(s, tenant_id)
                    snap = await _cairn_gs.project_progress_snapshot(s, tenant_id, project_id)
                    return snap.status, snap.total_intents, snap.concluded_intents

            async def _on_progress(progress: int) -> None:
                async with session_factory() as s, s.begin():
                    await _set_tenant(s, tenant_id)
                    await _update_scan_phase_status(s, scan_id, "cairn", "running", progress)

            async def _cancelled() -> bool:
                async with session_factory() as s:
                    await _set_tenant(s, tenant_id)
                    return await scan_row_is_cancelled(s, scan_id)

            reason = await await_cairn_project(
                get_state=_get_state,
                on_progress=_on_progress,
                is_cancelled=_cancelled,
                poll_interval=poll,
                max_wait_seconds=deadline,
            )
            if reason in ("timeout", "cancelled"):
                async with session_factory() as s, s.begin():
                    await _set_tenant(s, tenant_id)
                    await _cairn_gs.stop_projects_for_scan(s, tenant_id, scan_id)
            logger.info(
                "cairn_engine_wait_done",
                extra={"event": "cairn_engine_wait_done", "scan_id": scan_id, "reason": reason},
            )
            return reason
        finally:
            await engine.dispose()
    except Exception as exc:  # noqa: BLE001 — never block reporting on engine wait
        logger.warning(
            "cairn_engine_wait_failed",
            extra={"event": "cairn_engine_wait_failed", "scan_id": scan_id, "error": str(exc)},
        )
        return "error"


async def run_scan_state_machine(
    session: AsyncSession,
    scan_id: str,
    tenant_id: str,
    target: str,
    options: dict,
) -> None:
    """
    Execute the full scan pipeline in ``PHASE_ORDER``: source_analysis -> recon ->
    quick_fuzz -> threat_modeling -> vuln_analysis -> exploitation ->
    post_exploitation -> reporting.
    Records scan_steps, scan_events, updates scan.phase/status.
    """
    # 0. WP D — fail-closed governance scope gate (runs before anything else).
    # Inert unless the scan carries a ``governance_engagement_id`` (distinct from the
    # recon-campaign ``engagement_id``); when present, an out-of-scope target/action,
    # a revoked/expired/unknown/cross-tenant engagement denies the whole scan up front.
    if settings.governance_scope_enforcement_enabled and isinstance(options, dict):
        _gov_engagement_id = options.get("governance_engagement_id")
        if _gov_engagement_id:
            try:
                await enforce_engagement_scope(
                    session,
                    governance_engagement_id=str(_gov_engagement_id),
                    tenant_id=tenant_id,
                    target=target,
                    action="scan",
                )
            except ScopeViolation:
                logger.warning(
                    "governance_scope_denied",
                    extra={
                        "event": "governance_scope_denied",
                        "scan_id": scan_id,
                        "governance_engagement_id": str(_gov_engagement_id),
                        "target": target,
                    },
                )
                raise

    # 1. Initialize subsystems (non-blocking on failure)
    subsystems = await _init_scan_subsystems(scan_id, tenant_id, target, options)

    clear_tool_availability_cache()

    # 2. Detect resume plan, restore prior outputs
    resume_plan, ctx = await _detect_resume_plan(session, scan_id, options, target)

    # 3. Start heartbeat
    heartbeat_task = asyncio.create_task(_heartbeat_loop(session, scan_id, _SCAN_HEARTBEAT_SEC))

    cost_tracker = subsystems.get("cost_tracker")
    evidence_chain = subsystems.get("evidence_chain")
    episodic_memory = subsystems.get("episodic_memory")
    event_bus = subsystems.get("event_bus")

    if is_quick_execution(options):
        _ensure_quick_budget(scan_id, tenant_id, options)

    # R11 — freeze the resolved profile into a durable checkpoint in scan.options
    # so resume uses the immutable context (not re-interpreted input). Opt-in.
    if settings.profile_checkpoint_enabled and isinstance(options, dict):
        try:
            from src.orchestration.checkpoint_persistence import init_scan_checkpoint

            await init_scan_checkpoint(
                session,
                scan_id=scan_id,
                tenant_id=tenant_id,
                options=options,
                current_phase=PHASE_ORDER[0].value,
            )
        except Exception as _cp_exc:  # noqa: BLE001 — checkpoint must never block a scan
            logger.debug("scan_checkpoint_init_failed", extra={"error": str(_cp_exc)})

    # Mode-B: engine=cairn drives the whole scan via the Cairn blackboard; create
    # the linked project once, wait for it to reach a terminal state (mapping graph
    # progress onto Scan.progress), then the phase loop below runs only reporting.
    if _cairn_engine_active(options):
        _cairn_project_id = await _ensure_cairn_engine_project(
            session, scan_id, tenant_id, target, options
        )
        if _cairn_project_id:
            await _run_cairn_engine_wait(scan_id, tenant_id, _cairn_project_id)

    cancelled = False
    # 4. Phase loop
    for order_index, phase in enumerate(PHASE_ORDER):
        if await scan_row_is_cancelled(session, scan_id):
            await propagate_scan_cancellation(
                scan_id=scan_id,
                tenant_id=tenant_id,
                reason="status_cancelled",
                session=session,
                revoke_workers=False,
            )
            cancelled = True
            break

        if phase in resume_plan and resume_plan.get(phase) == ResumeDecision.SKIP:
            logger.info("Skipping completed phase %s (resume)", phase.value)
            continue

        # Mode-B: the Cairn engine replaces discovery/analysis/exploitation; only
        # reporting runs in the linear loop (guarded — no effect unless engine=cairn).
        if _cairn_skips_phase(options, phase):
            logger.info(
                "phase_skipped_by_cairn_engine",
                extra={
                    "event": "phase_skipped_by_cairn_engine",
                    "scan_id": scan_id,
                    "phase": phase.value,
                },
            )
            continue

        progress = _phase_to_progress(phase)
        skip_reason = _quick_phase_skip_reason(
            phase,
            scan_id=scan_id,
            options=options,
            resume_decision=resume_plan.get(phase),
        )
        if skip_reason:
            await _persist_quick_phase_skip(
                session=session,
                tenant_id=tenant_id,
                scan_id=scan_id,
                phase=phase,
                ctx=ctx,
                target=target,
                reason=skip_reason,
                order_index=order_index,
                progress=progress,
            )
            continue

        if cost_tracker is not None:
            try:
                _budget_enforcer = BudgetEnforcer(cost_tracker)
                _budget_enforcer.check()
            except Exception as _budget_exc:
                if "BudgetExceeded" in type(_budget_exc).__name__ or "BudgetExceeded" in str(
                    type(_budget_exc)
                ):
                    logger.warning(
                        "scan_budget_exceeded",
                        extra={
                            "scan_id": scan_id,
                            "phase": phase.value,
                            "cost_usd": cost_tracker.total_cost_usd,
                        },
                    )
                    break
                logger.warning(
                    "budget_check_non_fatal",
                    extra={
                        "scan_id": scan_id,
                        "phase": phase.value,
                        "error": str(_budget_exc),
                    },
                )

        progress = _phase_to_progress(phase)
        phase_str = phase.value
        phase_start_time = time.monotonic()

        # --- Build auth config & scope context ---
        auth_config_obj = None
        if options:
            try:
                auth_config_obj = TargetConfig.from_scan_options(options)
            except Exception as _ac_exc:
                logger.warning(
                    "auth_config_load_failed",
                    extra={
                        "scan_id": scan_id,
                        "phase": phase_str,
                        "error": str(_ac_exc),
                    },
                )

        scope_context: dict[str, Any] | None = None
        if options and phase in (
            ScanPhase.SOURCE_ANALYSIS,
            ScanPhase.RECON,
            ScanPhase.QUICK_FUZZ,
            ScanPhase.THREAT_MODELING,
            ScanPhase.VULN_ANALYSIS,
            ScanPhase.EXPLOITATION,
            ScanPhase.POST_EXPLOITATION,
            ScanPhase.REPORTING,
        ):
            try:
                if auth_config_obj is not None:
                    scope_context = rules_of_engagement_to_prompt_context(auth_config_obj)
            except Exception as _sc_exc:
                logger.warning(
                    "scope_context_failed",
                    extra={"scan_id": scan_id, "error": str(_sc_exc)},
                )

        # --- Build phase input ---
        input_data = await _build_phase_input(
            phase=phase,
            ctx=ctx,
            options=options,
            target=target,
            session=session,
            tenant_id=tenant_id,
            scan_id=scan_id,
            episodic_memory=episodic_memory,
        )

        exec_preflight = attach_execution_mode_to_input(
            input_data,
            options if isinstance(options, dict) else {},
            tenant_id=tenant_id,
            scan_id=scan_id,
            engagement_id=str(options.get("engagement_id")) if options else None,
        )
        logger.info(
            "phase_execution_mode_preflight",
            extra={
                "event": "phase_execution_mode_preflight",
                "scan_id": scan_id,
                "phase": phase_str,
                "mode": exec_preflight.mode,
                "lab_lease_active": exec_preflight.lab_lease_active,
                "reason": exec_preflight.reason,
                "deny_code": exec_preflight.deny_code,
            },
        )

        # LAB without usable lease (missing / kill-switched / expired) — fail closed.
        if exec_preflight.deny_code and not exec_preflight.lab_lease_active:
            await _update_scan_phase_status(session, scan_id, phase_str, "failed", progress)
            await _record_event(
                session,
                tenant_id,
                scan_id,
                "progress",
                phase_str,
                progress,
                message="LAB mode requires a usable execution lease",
                data={
                    "code": "lab_lease_required",
                    "deny_code": exec_preflight.deny_code,
                    "reason": exec_preflight.reason,
                },
            )
            await session.commit()
            raise LabLeaseRequiredError(exec_preflight.reason or "lab_lease_required")

        # Inject dynamic auth_config & scope_context into input_data
        if auth_config_obj and phase == ScanPhase.EXPLOITATION:
            input_data["auth_config"] = (
                auth_config_obj.model_dump() if hasattr(auth_config_obj, "model_dump") else None
            )
        if phase == ScanPhase.REPORTING:
            input_data["scope_config"] = scope_context

        # --- Policy gate: exploitation approval ---
        if phase == ScanPhase.EXPLOITATION:
            needs_approval = await _check_exploitation_approval_required(
                session, tenant_id, scan_id, options
            )
            if needs_approval:
                await _update_scan_phase_status(
                    session, scan_id, phase_str, "awaiting_approval", progress
                )
                await _record_event(
                    session,
                    tenant_id,
                    scan_id,
                    "progress",
                    phase_str,
                    progress,
                    message="Exploitation requires approval",
                    data={"code": "approval_required"},
                )
                await _enqueue_exploitation_approval(
                    session, tenant_id=tenant_id, scan_id=scan_id, target=target
                )
                await session.commit()
                raise ExploitationApprovalRequiredError(
                    "Exploitation phase requires approval per policy"
                )

        # --- Record scan step ---
        step = await _record_step(session, tenant_id, scan_id, phase, "running", order_index)

        # --- Execute the phase ---
        output_data = await _execute_phase(
            phase=phase,
            ctx=ctx,
            input_data=input_data,
            subsystems=subsystems,
            session=session,
            scan_id=scan_id,
            tenant_id=tenant_id,
            target=target,
            options=options,
            step=step,
            progress=progress,
            heartbeat_task=heartbeat_task,
            order_index=order_index,
            cost_tracker=cost_tracker,
            event_bus=event_bus,
            auth_config_obj=auth_config_obj,
            scope_context=scope_context,
        )

        # --- Post-phase: duration, evidence chain, persistence ---
        phase_duration = time.monotonic() - phase_start_time
        record_phase_duration(phase_str, phase_duration)

        if evidence_chain is not None:
            try:
                if phase == ScanPhase.VULN_ANALYSIS and ctx.vuln_out:
                    for _f in (ctx.vuln_out.findings or [])[:20]:
                        fid = str(_f.get("finding_id", _f.get("id", "")))
                        # R-5.1.2 (wave 3, etap 4b): the audit chain records the
                        # same arbiter-adjudicated tier that is persisted on the
                        # Finding row (cap-only; min is idempotent, so a finding
                        # adjudicated again at persistence yields the same tier).
                        # In shadow mode the model tier is recorded unchanged.
                        _adj = adjudicate_finding_tier(_f, verify_artifact=object_key_exists)
                        _applied = (
                            _adj.tier if settings.evidence_arbiter_enforced else _adj.model_tier
                        )
                        # 0/None is outside the valid 1..4 range — fall back to
                        # the honest INFORMATIONAL floor.
                        _tier = (
                            _applied if _applied is not None else int(EvidenceTier.INFORMATIONAL)
                        )
                        evidence_chain.add_finding_link(
                            finding_id=fid,
                            title=str(_f.get("title", _f.get("name", ""))),
                            severity=str(_f.get("severity", "info")),
                            evidence_tier=_tier,
                        )
                elif phase == ScanPhase.EXPLOITATION and ctx.exploit_out:
                    for _e in (ctx.exploit_out.exploits or [])[:20]:
                        fid = str(_e.get("finding_id", _e.get("id", "")))
                        poc = str(_e.get("poc_curl", _e.get("poc", "")))
                        if poc:
                            evidence_chain.add_poc_link(
                                finding_id=fid,
                                poc_type="curl",
                                poc_hash=evidence_chain._hash_content(poc),
                            )
                elif phase == ScanPhase.REPORTING and ctx.report_out:
                    # Scan-level "report generated" anchor in the evidence chain.
                    # add_remediation_link takes (finding_id, recommendation) — the
                    # previous scan_id=/description= kwargs raised TypeError every
                    # reporting phase (caught below, so the chain silently lost this link).
                    evidence_chain.add_remediation_link(
                        finding_id=scan_id, recommendation="Report generated"
                    )
            except Exception as _ec_link_exc:
                logger.warning(
                    "evidence_chain_link_failed",
                    extra={
                        "scan_id": scan_id,
                        "phase": phase_str,
                        "error": str(_ec_link_exc),
                    },
                )

        await _persist_phase_output(session, tenant_id, scan_id, phase_str, output_data)
        if phase in (
            ScanPhase.RECON,
            ScanPhase.QUICK_FUZZ,
            ScanPhase.VULN_ANALYSIS,
            ScanPhase.POST_EXPLOITATION,
        ):
            await _upload_raw_phase_snapshot(
                tenant_id, scan_id, phase_str, "phase_output_final", output_data
            )
            await _upload_raw_phase_snapshot(
                tenant_id,
                scan_id,
                phase_str,
                "phase_execution_summary",
                {
                    "phase": phase_str,
                    "order_index": order_index,
                    "duration_seconds": round(phase_duration, 2),
                },
            )
        await _record_timeline_entry(
            session,
            tenant_id,
            scan_id,
            phase_str,
            order_index,
            {
                "phase": phase_str,
                "output": output_data,
                "duration_seconds": round(phase_duration, 2),
            },
        )
        # Adaptive-driver seam (overhaul §6): flag-gated, append-only, tool-free.
        # Off by default -> no-op. On -> record one extra AssetGraph coverage entry
        # derived from this phase's output; never mutates existing artifacts.
        _adaptive_cov = adaptive_coverage_snapshot(
            output_data, enabled=settings.argus_adaptive_loop
        )
        if _adaptive_cov is not None:
            await _record_timeline_entry(
                session,
                tenant_id,
                scan_id,
                phase_str,
                order_index,
                _adaptive_cov,
            )
        await _record_event(
            session,
            tenant_id,
            scan_id,
            "phase_complete",
            phase_str,
            progress,
            message=f"Completed {phase_str}",
            data=output_data,
        )
        logger.info(
            "Phase completed",
            extra={
                "event_type": "phase_complete",
                "phase": phase_str,
                "scan_id": scan_id,
                "duration_seconds": round(phase_duration, 2),
            },
        )
        await session.execute(
            update(ScanStep).where(cast(ScanStep.id, String) == step.id).values(status="completed")
        )
        await session.commit()

    # 5. Heartbeat cleanup
    heartbeat_task.cancel()
    with suppress(asyncio.CancelledError):
        await heartbeat_task

    if cancelled or await scan_row_is_cancelled(session, scan_id):
        raise ScanCancelledError(scan_id)

    # 6. Finalize scan (deadline still publishes the report)
    await _finalize_scan(session, scan_id, tenant_id, target, options, ctx, subsystems)
