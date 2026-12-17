"""Celery tasks — scan phase execution, tool runs (Phase 5)."""

import asyncio
import logging
from typing import Any

from celery.exceptions import MaxRetriesExceededError
from sqlalchemy import String, cast, select, update

from src.celery_app import app
from src.core.config import settings
from src.db.models import Report, Scan
from src.db.session import create_task_engine_and_session, set_session_tenant
from src.governance.engagement import ScopeViolation
from src.orchestration.distributed_lease import LeaseContendedError
from src.orchestration.state_machine import (
    ExploitationApprovalRequiredError,
    LabLeaseRequiredError,
    run_scan_state_machine,
)
from src.policy.scan_queue import notify_scan_finished
from src.quick.cancellation import (
    ScanCancelledError,
    is_scan_cancelled,
    register_celery_task_id,
    unregister_celery_task_id,
)
from src.quick.scheduler import (
    deadline_from_options,
    seconds_until_deadline,
)
from src.quick.workflow import is_quick_execution
from src.recon.vulnerability_analysis.active_scan.mcp_runner import (
    run_va_active_scan_sync,
)
from src.tools.executor import execute_command
from src.tools.guardrails import validate_target_for_tool

logger = logging.getLogger(__name__)

_TRANSIENT_RETRY_TYPES = (ConnectionError, TimeoutError, OSError, asyncio.TimeoutError)
_DEFAULT_SCAN_TIMEOUT_SEC = 86400.0
_REPORT_GRACE_SEC = 30.0


def _scan_wait_timeout_seconds(options: dict) -> float:
    deadline = deadline_from_options(options)
    if deadline is None:
        return _DEFAULT_SCAN_TIMEOUT_SEC
    remaining = seconds_until_deadline(deadline)
    return max(_REPORT_GRACE_SEC, remaining + _REPORT_GRACE_SEC)


# User-safe failure reasons for ``scans.error_message``. The raw ``str(exc)`` is
# NEVER surfaced — it can carry internal file paths, SQL, target internals or
# secrets, and this column is returned by the public ``GET /scans/:id``. Known
# exception types map to fixed strings; every other exception yields a generic
# message. Operators still get the full traceback in the server log (keyed by
# scan_id) — see the ``logger.error(..., exc_info=True)`` at the failure site.
# Order matters: more specific types first (``TimeoutError`` is an ``OSError``).
_SAFE_FAILURE_REASONS: tuple[tuple[type[BaseException], str], ...] = (
    (TimeoutError, "Scan exceeded its time budget before finishing. Please retry."),
    (ConnectionError, "A network error interrupted the scan. Please retry."),
    (OSError, "A network error interrupted the scan. Please retry."),
)
_GENERIC_FAILURE_REASON = "Scan failed due to an internal error. Please retry or contact support."


def _scan_failure_summary(exc: BaseException) -> str:
    """User-safe reason a scan failed, for the public ``scans.error_message``.

    Maps known exception types to fixed strings and falls back to a generic
    message — raw exception text is never returned, so no internal detail leaks
    to the API/UI. The full exception is logged server-side for operators.
    """
    for exc_type, reason in _SAFE_FAILURE_REASONS:
        if isinstance(exc, exc_type):
            return reason
    return _GENERIC_FAILURE_REASON


def _is_transient_error(exc: BaseException) -> bool:
    return isinstance(exc, _TRANSIENT_RETRY_TYPES)


def _quick_retry_allowed(options: dict, scan_id: str) -> bool:
    if is_scan_cancelled(scan_id):
        return False
    if not is_quick_execution(options):
        return False
    deadline = deadline_from_options(options)
    if deadline is None:
        return True
    return seconds_until_deadline(deadline) > 0


def _kill_switch_block_reason(tenant_id: str) -> str | None:
    """Fail-closed emergency-stop check for the interactive scan path (audit C3).

    Returns a short reason string when dispatch must be blocked (an active
    global/tenant stop, or an unreachable kill-switch store), else ``None``.
    Mirrors the fail-closed posture scheduling/scan_trigger.py uses for the
    scheduled path, and is the authoritative gate admin run-now explicitly
    defers to (``admin_schedules._ensure_kill_switch_clear``): the interactive
    dispatch previously never consulted the kill switch at all.

    Note KillSwitchService's split contract: ``is_blocked`` is a fail-OPEN
    *read* (a transient Redis outage must not block every tenant globally), so a
    dispatch gate that wants to fail CLOSED checks ``.available`` itself rather
    than rely on ``is_blocked`` raising. Better to drop a scan than run one we
    cannot emergency-stop. (Redis also backs the Celery broker, so if this task
    is executing at all the store is almost always reachable.)
    """
    try:
        from src.core.redis_client import get_redis
        from src.policy.kill_switch import KillSwitchService

        service = KillSwitchService(get_redis())
        if not service.available:
            return "unavailable"
        verdict = service.is_blocked(tenant_id)
        if verdict.blocked:
            return verdict.scope.value if verdict.scope else "blocked"
        return None
    except Exception:
        logger.warning(
            "scan_phase.kill_switch_check_failed_fail_closed",
            extra={"event": "scan_phase.kill_switch_check_failed_fail_closed"},
            exc_info=True,
        )
        return "unavailable"


@app.task(
    bind=True,
    name="argus.scan_phase",
    acks_late=True,
    reject_on_worker_lost=True,
    max_retries=1,
)
def scan_phase_task(
    _self,
    scan_id: str,
    tenant_id: str,
    target_url: str,
    options: dict,
) -> dict[str, Any]:
    """
    Execute full scan pipeline in background.
    Runs state machine: recon -> threat_modeling -> vuln_analysis -> exploitation -> post_exploitation -> reporting.
    Quick mode skips exploitation/post_exploitation and honors cancel + deadline.
    """
    celery_id = str(getattr(getattr(_self, "request", None), "id", "") or "")
    if celery_id:
        register_celery_task_id(scan_id, celery_id)

    async def _run():
        engine, session_factory = create_task_engine_and_session()
        try:
            async with session_factory() as session:
                await set_session_tenant(session, tenant_id)
                status_row = await session.execute(
                    select(Scan.status).where(cast(Scan.id, String) == scan_id)
                )
                current_status = str(status_row.scalar_one_or_none() or "").lower()
                if current_status == "cancelled":
                    await notify_scan_finished(tenant_id)
                    return {"status": "cancelled", "scan_id": scan_id}
                if current_status == "completed":
                    return {"status": "completed", "scan_id": scan_id}
                ks_reason = _kill_switch_block_reason(tenant_id)
                if ks_reason is not None:
                    logger.info(
                        "scan_phase.skipped_kill_switch",
                        extra={
                            "event": "scan_phase.skipped_kill_switch",
                            "scan_id": scan_id,
                            "reason": ks_reason,
                        },
                    )
                    await session.execute(
                        update(Scan)
                        .where(cast(Scan.id, String) == scan_id)
                        .values(
                            status="failed",
                            error_message=(
                                "Scan blocked by an active emergency stop (kill switch)."
                            ),
                        )
                    )
                    await session.commit()
                    await notify_scan_finished(tenant_id)
                    return {"status": "skipped_kill_switch", "scan_id": scan_id}
                wait_timeout = _scan_wait_timeout_seconds(
                    options if isinstance(options, dict) else {}
                )
                try:
                    await asyncio.wait_for(
                        run_scan_state_machine(session, scan_id, tenant_id, target_url, options),
                        timeout=wait_timeout,
                    )
                    return {"status": "completed", "scan_id": scan_id}
                except ScanCancelledError:
                    await notify_scan_finished(tenant_id)
                    return {"status": "cancelled", "scan_id": scan_id}
                except TimeoutError:
                    quick = is_quick_execution(options)
                    if quick:
                        logger.warning(
                            "quick_scan_deadline_timeout",
                            extra={
                                "event": "quick_scan_deadline_timeout",
                                "scan_id": scan_id,
                            },
                        )
                    timeout_reason = (
                        "Scan exceeded its time budget before finishing. "
                        "Try a deeper tier or retry."
                        if quick
                        else "Scan exceeded the maximum run time (24h) and was stopped."
                    )
                    async with session_factory() as err_session:
                        await set_session_tenant(err_session, tenant_id)
                        await err_session.execute(
                            update(Scan)
                            .where(cast(Scan.id, String) == scan_id)
                            .values(
                                status="failed",
                                phase="timeout",
                                error_message=timeout_reason,
                            )
                        )
                        await err_session.commit()
                    logger.error(
                        "Scan timed out after 24h",
                        extra={"scan_id": scan_id},
                    )
                    await notify_scan_finished(tenant_id)
                    return {"status": "timeout", "scan_id": scan_id}
                except ExploitationApprovalRequiredError:
                    return {"status": "awaiting_approval", "scan_id": scan_id}
                except LeaseContendedError as contended:
                    # §8.1: distributed-pool contention is scheduling backpressure,
                    # never a scan failure. Defer via a bounded Celery retry with
                    # backoff; on exhaustion leave the scan un-failed for the queue
                    # poller to re-dispatch (the deadline bound).
                    logger.info(
                        "scan_phase_lease_contended_defer",
                        extra={
                            "event": "scan_phase_lease_contended_defer",
                            "scan_id": scan_id,
                            "reason": str(contended),
                        },
                    )
                    try:
                        raise _self.retry(exc=contended, countdown=15, max_retries=6) from contended
                    except MaxRetriesExceededError:
                        await notify_scan_finished(tenant_id)
                        return {
                            "status": "deferred",
                            "scan_id": scan_id,
                            "error": "pool_contended",
                        }
                except LabLeaseRequiredError as lease_exc:
                    logger.error(
                        "lab_lease_required",
                        extra={
                            "event": "lab_lease_required",
                            "scan_id": scan_id,
                            "reason": str(lease_exc),
                        },
                    )
                    await notify_scan_finished(tenant_id)
                    return {
                        "status": "failed",
                        "scan_id": scan_id,
                        "error": "lab_lease_required",
                    }
                except ScopeViolation as scope_exc:
                    # WP D — fail-closed governance deny. Not a crash and never a
                    # retry: mark the scan failed with a user-safe reason and stop.
                    logger.warning(
                        "scan_denied_out_of_scope",
                        extra={
                            "event": "scan_denied_out_of_scope",
                            "scan_id": scan_id,
                            "reason": str(scope_exc),
                        },
                    )
                    async with session_factory() as err_session:
                        await set_session_tenant(err_session, tenant_id)
                        await err_session.execute(
                            update(Scan)
                            .where(cast(Scan.id, String) == scan_id)
                            .values(
                                status="failed",
                                phase="denied_out_of_scope",
                                error_message=(
                                    "Scan denied: target or action is outside the "
                                    "authorized engagement scope."
                                ),
                            )
                        )
                        await err_session.commit()
                    await notify_scan_finished(tenant_id)
                    return {"status": "denied_out_of_scope", "scan_id": scan_id}
                except Exception as exc:
                    if _is_transient_error(exc) and _quick_retry_allowed(
                        options if isinstance(options, dict) else {},
                        scan_id,
                    ):
                        logger.warning(
                            "scan_phase_transient_retry",
                            extra={
                                "event": "scan_phase_transient_retry",
                                "scan_id": scan_id,
                                "exception_type": type(exc).__name__,
                            },
                        )
                        raise _self.retry(exc=exc, countdown=10) from exc
                    # Full detail stays server-side only (keyed by scan_id); the
                    # DB/API gets a sanitized, user-safe reason.
                    logger.error(
                        "scan_failed_unexpected",
                        extra={
                            "event": "scan_failed_unexpected",
                            "scan_id": scan_id,
                            "exception_type": type(exc).__name__,
                        },
                        exc_info=True,
                    )
                    async with session_factory() as err_session:
                        await set_session_tenant(err_session, tenant_id)
                        await err_session.execute(
                            update(Scan)
                            .where(cast(Scan.id, String) == scan_id)
                            .values(
                                status="failed",
                                phase="failed",
                                error_message=_scan_failure_summary(exc),
                            )
                        )
                        await err_session.commit()

                    await notify_scan_finished(tenant_id)
                    raise
        finally:
            await engine.dispose()

    try:
        return asyncio.run(_run())
    finally:
        if celery_id:
            unregister_celery_task_id(scan_id, celery_id)


def _sync_run_generate_report(
    report_id: str,
    tenant_id: str,
    scan_id: str | None,
    formats: list[str] | None,
    *,
    include_minio: bool = True,
) -> dict[str, Any]:
    """RPT-006 — shared Celery body: ReportGenerator pipeline, MinIO, ReportObject upserts."""
    from src.reports.report_pipeline import run_generate_report_pipeline

    async def _run():
        engine, session_factory = create_task_engine_and_session()
        try:
            async with session_factory() as session:
                await set_session_tenant(session, tenant_id)
                return await run_generate_report_pipeline(
                    session,
                    report_id=report_id,
                    tenant_id=tenant_id,
                    scan_id_hint=scan_id,
                    formats=formats,
                    include_minio=include_minio,
                )
        finally:
            await engine.dispose()

    return asyncio.run(_run())


@app.task(bind=True, name="argus.generate_all_reports")
def generate_all_reports_task(
    _self,
    tenant_id: str,
    scan_id: str,
    bundle_id: str,
    report_ids: list[str],
) -> dict[str, Any]:
    """Run ``run_generate_report_pipeline`` for each report id with bounded concurrency (semaphore 4)."""
    from src.reports.report_pipeline import (
        normalize_generation_formats,
        run_generate_report_pipeline,
    )

    async def _run_one(rid: str) -> dict[str, Any]:
        engine, session_factory = create_task_engine_and_session()
        try:
            async with session_factory() as session:
                await set_session_tenant(session, tenant_id)
                res = await session.execute(select(Report).where(cast(Report.id, String) == rid))
                rep = res.scalar_one_or_none()
                if not rep:
                    return {
                        "status": "failed",
                        "report_id": rid,
                        "error": "Report not found",
                    }
                row_formats = normalize_generation_formats(None, rep.requested_formats)
                return await run_generate_report_pipeline(
                    session,
                    report_id=rid,
                    tenant_id=tenant_id,
                    scan_id_hint=scan_id,
                    formats=row_formats,
                    include_minio=True,
                )
        finally:
            await engine.dispose()

    async def _tiers_for(rids: list[str]) -> dict[str, str]:
        """Map report_id -> tier for the given ids (one read)."""
        engine, session_factory = create_task_engine_and_session()
        try:
            async with session_factory() as session:
                await set_session_tenant(session, tenant_id)
                res = await session.execute(
                    select(Report.id, Report.tier).where(cast(Report.id, String).in_(rids))
                )
                return {str(r[0]): str(r[1] or "") for r in res.all()}
        finally:
            await engine.dispose()

    async def _run_all() -> dict[str, Any]:
        # Valhalla reports run the heavy LLM sections (~minutes each on local models)
        # and would serialize the whole bundle on worker-reports. Offload them to the
        # dedicated argus.reports.valhalla queue so Midgard/Asgard render promptly on
        # worker-reports; the light tiers run inline here.
        tiers = await _tiers_for(report_ids)
        inline_ids: list[str] = []
        dispatched_valhalla: list[str] = []
        for rid in report_ids:
            if tiers.get(rid, "").lower() == "valhalla":
                try:
                    generate_report_task.apply_async(
                        args=[rid, tenant_id, scan_id, None],
                        kwargs={"include_minio": True},
                        queue="argus.reports.valhalla",
                    )
                    dispatched_valhalla.append(rid)
                except Exception:
                    logger.exception(
                        "valhalla_dispatch_failed",
                        extra={"event": "valhalla_dispatch_failed", "report_id": rid},
                    )
                    inline_ids.append(rid)  # fail-safe: render inline rather than drop
            else:
                inline_ids.append(rid)

        sem = asyncio.Semaphore(1)

        async def _bounded(rid: str) -> dict[str, Any]:
            async with sem:
                return await _run_one(rid)

        results = await asyncio.gather(
            *(_bounded(rid) for rid in inline_ids),
            return_exceptions=True,
        )
        normalized: list[dict[str, Any]] = []
        for i, r in enumerate(results):
            rid = inline_ids[i] if i < len(inline_ids) else ""
            if isinstance(r, Exception):
                logger.error(
                    "generate_all_report_item_failed",
                    extra={
                        "event": "generate_all_report_item_failed",
                        "report_id": rid,
                        "bundle_id": bundle_id,
                    },
                    exc_info=r,
                )
                normalized.append({"status": "failed", "report_id": rid, "error": "task_error"})
            else:
                normalized.append(r)  # type: ignore[arg-type]
        for rid in dispatched_valhalla:
            normalized.append(
                {"status": "dispatched", "report_id": rid, "queue": "argus.reports.valhalla"}
            )
        ok = sum(1 for x in normalized if x.get("status") == "completed")
        return {
            "bundle_id": bundle_id,
            "scan_id": scan_id,
            "completed": ok,
            "dispatched_valhalla": len(dispatched_valhalla),
            "total": len(report_ids),
            "results": normalized,
        }

    try:
        return asyncio.run(_run_all())
    except Exception:
        logger.exception(
            "generate_all_reports_task_failed",
            extra={"event": "generate_all_reports_task_failed", "bundle_id": bundle_id},
        )
        return {"status": "failed", "bundle_id": bundle_id, "error": "task_error"}


@app.task(bind=True, name="argus.generate_report")
def generate_report_task(
    _self,
    report_id: str,
    tenant_id: str,
    scan_id: str | None = None,
    formats: list[str] | None = None,
    include_minio: bool = True,
) -> dict[str, Any]:
    """
    Full report generation: collect scan data, sync AI sections, render HTML/JSON/CSV/PDF,
    upload to reports bucket, upsert ReportObject per format.
    """
    try:
        return _sync_run_generate_report(
            report_id,
            tenant_id,
            scan_id,
            formats,
            include_minio=include_minio,
        )
    except Exception:
        logger.exception(
            "generate_report_task_failed",
            extra={"event": "generate_report_task_failed", "report_id": report_id},
        )
        return {"status": "failed", "report_id": report_id, "error": "task_error"}


@app.task(bind=True, name="argus.report_generation")
def report_generation_task(
    _self,
    report_id: str,
    tenant_id: str,
    scan_id: str,
    _target: str,
    formats: list[str],
) -> dict[str, Any]:
    """Legacy task name; same behavior as ``argus.generate_report``."""
    try:
        return _sync_run_generate_report(report_id, tenant_id, scan_id, formats)
    except Exception:
        logger.exception(
            "report_generation_task_failed",
            extra={"event": "report_generation_task_failed", "report_id": report_id},
        )
        return {"status": "failed", "report_id": report_id, "error": "task_error"}


@app.task(bind=True, name="argus.exploitation", max_retries=1)
def run_exploitation(
    self,
    engagement_id: str,
    run_id: str,
    options: dict | None = None,
) -> dict[str, Any]:
    """Execute Stage 4 exploitation pipeline in background."""

    async def _run():
        from src.recon.exploitation.pipeline import execute_exploitation_run

        engine, session_factory = create_task_engine_and_session()
        try:
            async with session_factory() as session:
                result = await execute_exploitation_run(
                    engagement_id,
                    run_id,
                    db=session,
                    options=options,
                )
                await session.commit()
                return result
        finally:
            await engine.dispose()

    try:
        return asyncio.run(_run())
    except Exception as exc:
        logger.exception(
            "Exploitation task failed",
            extra={"engagement_id": engagement_id, "run_id": run_id},
        )
        raise self.retry(exc=exc, countdown=60) from exc


@app.task(bind=True, name="argus.ai_text_generation")
def ai_text_generation_task(
    _self,
    tenant_id: str,
    scan_id: str,
    tier: str,
    section_key: str,
    input_payload: dict,
) -> dict[str, Any]:
    """
    Generate a single report section via LLM with deterministic Redis cache
    (tenant_id, scan_id, tier, section_key, payload hash, prompt version).
    """
    from src.core.redis_client import get_redis
    from src.reports.ai_text_generation import run_ai_text_generation

    redis_client = get_redis()
    return run_ai_text_generation(
        tenant_id,
        scan_id,
        tier,
        section_key,
        input_payload,
        redis_client=redis_client,
    )


@app.task(bind=True, name="argus.tool_run")
def tool_run_task(
    _self,
    tool_name: str,
    command: str,
    target: str | None = None,
    use_sandbox: bool | None = None,
    scan_options: dict[str, Any] | None = None,
    tenant_id: str | None = None,
    scan_id: str | None = None,
    engagement_id: str | None = None,
) -> dict[str, Any]:
    """
    Execute security tool command in background.
    Validates target via guardrails before execution.
    """
    if target:
        validation = validate_target_for_tool(target, tool_name)
        if not validation["allowed"]:
            return {
                "success": False,
                "stdout": "",
                "stderr": validation["reason"],
                "return_code": -1,
                "execution_time": 0.0,
            }

    use_sb = use_sandbox if use_sandbox is not None else settings.sandbox_enabled
    result = execute_command(
        command,
        use_cache=False,
        use_sandbox=use_sb,
        scan_id=scan_id,
        tenant_id=tenant_id,
        scan_options=scan_options,
        engagement_id=engagement_id,
        target=target,
    )
    result["tool"] = tool_name
    return result


@app.task(bind=True, name="argus.va_active_scan_tool")
def va_active_scan_tool_task(
    _self,
    tool_name: str,
    target: str,
    argv: list[str],
    timeout_sec: float,
    use_sandbox: bool = False,
) -> dict[str, Any]:
    """
    OWASP-003 — run VA active-scan tool via policy/guardrails/subprocess (JSON-serializable args for Celery).
    """
    try:
        out = run_va_active_scan_sync(
            tool_name=tool_name,
            target=target,
            argv=argv,
            timeout_sec=timeout_sec,
            use_sandbox=use_sandbox,
        )
        return dict(out)
    except Exception:
        logger.exception(
            "va_active_scan_tool_task_failed",
            extra={"event": "va_active_scan_tool_task_failed", "tool_name": tool_name},
        )
        return {
            "exit_code": -1,
            "stdout": "",
            "stderr": "",
            "duration_ms": 0,
            "tool_id": "",
            "error_reason": "task_error",
        }


# VA-003: named VA tool tasks (registers Celery task names on import)
from . import tools as _va_named_tool_tasks  # noqa: F401,E402
