"""KAL-007 — shared sandbox argv wrapping and simple subprocess execution.

Used by KAL MCP executor, generic ``execute_command``, VA active-scan docker prefix,
and recon adapters (e.g. searchsploit) so docker/exec and uncapped ``subprocess.run``
paths stay in one place.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
import time
from datetime import UTC, datetime
from typing import Any

from src.core.config import settings
from src.orchestration.execution_mode_context import lab_auto_approve_enabled
from src.orchestration.signed_tool_runner import run_coro_sync, run_signed_tool
from src.pipeline.contracts.tool_job import TargetKind
from src.sandbox.docker_gateway import DockerGatewayError, build_exec_argv, exec_in_sync

logger = logging.getLogger(__name__)

# Raw artifact logical keys (align with kal_searchsploit_intel / RawPhaseSink usage)
SEARCHSPLOIT_INTEL_RAW_ARTIFACT_KEY = "searchsploit_intel_raw"

_TOOL_AVAILABILITY_CACHE: dict[str, bool] = {}

_AVAILABILITY_CHECK_TIMEOUT = 5.0


def clear_tool_availability_cache() -> None:
    """Reset the per-scan availability cache (call at scan start/end)."""
    _TOOL_AVAILABILITY_CACHE.clear()


def check_tool_available(
    tool_binary: str,
    *,
    use_sandbox: bool = True,
) -> bool:
    """Check if *tool_binary* is reachable in the sandbox container (or locally).

    Results are cached for the lifetime of the scan to avoid repeated ``which`` calls.
    """
    cache_key = (
        f"{'sandbox' if (use_sandbox and settings.sandbox_enabled) else 'local'}:{tool_binary}"
    )
    cached = _TOOL_AVAILABILITY_CACHE.get(cache_key)
    if cached is not None:
        return cached

    available = False
    if use_sandbox and settings.sandbox_enabled:
        # F-H01 Stage 3: the `which` probe is a docker exec, so it goes through
        # the single gateway (which owns transport + argv construction). The
        # gateway swallows timeout/OSError into a non-success ExecResult.
        try:
            result = exec_in_sync(
                settings.sandbox_container_name,
                ["which", tool_binary],
                timeout=_AVAILABILITY_CHECK_TIMEOUT,
            )
            available = result.success and bool(result.stdout.strip())
        except DockerGatewayError:
            logger.warning(
                "tool_availability_check_failed",
                extra={
                    "event": "tool_availability_check_failed",
                    "binary": tool_binary,
                    "method": "sandbox",
                },
            )
    else:
        available = shutil.which(tool_binary) is not None

    _TOOL_AVAILABILITY_CACHE[cache_key] = available

    if not available:
        method = "sandbox" if (use_sandbox and settings.sandbox_enabled) else "local"
        logger.warning(
            "tool_not_found",
            extra={
                "event": "tool_not_found",
                "binary": tool_binary,
                "method": method,
            },
        )

    return available


def check_tool_available_with_fallback(
    tool_binary: str,
    *,
    use_sandbox: bool = True,
) -> dict[str, Any]:
    """Check tool availability and return a structured result dict.

    Keys: ``available``, ``binary``, ``checked_at``, ``method``.
    """
    method = "sandbox" if (use_sandbox and settings.sandbox_enabled) else "local"
    available = check_tool_available(tool_binary, use_sandbox=use_sandbox)
    return {
        "available": available,
        "binary": tool_binary,
        "checked_at": datetime.now(UTC).isoformat(),
        "method": method,
    }


def build_sandbox_exec_argv(
    argv: list[str],
    *,
    use_sandbox: bool,
    sandbox_workdir: str | None = None,
) -> list[str]:
    """Prefix *argv* with ``docker exec`` into the configured sandbox when requested.

    F-H01 Stage 3: the ``docker exec`` argv shape is built by the single gateway
    (:func:`src.sandbox.docker_gateway.build_exec_argv`) so there is one source of
    truth for it. Public signature preserved — many tests monkeypatch this symbol.
    """
    if use_sandbox and settings.sandbox_enabled:
        return build_exec_argv(
            settings.sandbox_container_name,
            list(argv),
            workdir=sandbox_workdir,
        )
    return list(argv)


def run_argv_simple_sync(
    run_parts: list[str],
    *,
    timeout_sec: float,
    tool_id: str | None = None,
    target: str | None = None,
    scan_options: dict[str, Any] | None = None,
    tenant_id: str | None = None,
    engagement_id: str | None = None,
) -> dict[str, Any]:
    """Run *run_parts* with ``subprocess.run`` (uncapped capture). Same shape as ``execute_command`` results.

    When ``scan_options`` is set, ``execution_lease_gate`` runs before docker exec.
    """
    if scan_options is not None and tool_id:
        from src.sandbox.execution_lease_gate import assert_execution_allowed

        try:
            assert_execution_allowed(
                tool_id,
                target or "",
                scan_options,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
            )
        except PermissionError as exc:
            logger.info(
                "sandbox_tool_runner_policy_denied",
                extra={
                    "event": "sandbox_tool_runner_policy_denied",
                    "tool_id": tool_id,
                    "reason": str(exc),
                },
            )
            return {
                "success": False,
                "stdout": "",
                "stderr": str(exc),
                "return_code": -1,
                "execution_time": 0.0,
            }

    # Single control plane (opt-in via ARGUS_RECON_SIGNED_RUNNER): route the tool
    # through the signed ToolRegistry + DockerSandboxAdapter. Argv is compiled
    # from the signed descriptor (the caller-built run_parts is NOT used), so this
    # is a deliberate, flag-gated behaviour change. Any gap (no tool_id / empty
    # target / uncatalogued / unmappable tool) returns None → fall through to the
    # legacy subprocess path below (strict superset while off). Callers own their
    # own artifact/MinIO handling, so nothing is lost by returning early here.
    if settings.argus_recon_signed_runner and tool_id:
        _to = (
            int(timeout_sec)
            if (timeout_sec and float(timeout_sec) > 0)
            else int(getattr(settings, "recon_tools_timeout", 300) or 300)
        )
        signed = run_coro_sync(
            run_signed_tool(
                tool_id,
                target or "",
                timeout=max(1, _to),
                scan_id=str((scan_options or {}).get("scan_id") or ""),
                tenant_id=str(tenant_id or ""),
                target_kind=(
                    TargetKind.URL
                    if (target or "").strip().startswith(("http://", "https://"))
                    else TargetKind.HOST
                ),
                correlation_id="argus-recon-tool",
                auto_approve=lab_auto_approve_enabled(scan_options),
            )
        )
        if signed is not None:
            rc = int(signed.get("exit_code", -1))
            return {
                "success": rc == 0,
                "stdout": str(signed.get("stdout", "")),
                "stderr": str(signed.get("stderr", "")),
                "return_code": rc,
                "execution_time": float(signed.get("duration_ms", 0)) / 1000.0,
            }

    start = time.perf_counter()
    t = float(timeout_sec)
    if t <= 0:
        t = float(max(1, int(getattr(settings, "recon_tools_timeout", 300) or 300)))
    try:
        proc = subprocess.run(
            run_parts,
            capture_output=True,
            text=True,
            timeout=t,
            shell=False,
        )
        elapsed = time.perf_counter() - start
        return {
            "success": proc.returncode == 0,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "return_code": proc.returncode,
            "execution_time": elapsed,
        }
    except subprocess.TimeoutExpired:
        elapsed = time.perf_counter() - start
        logger.warning(
            "sandbox_tool_runner_timeout",
            extra={"event": "sandbox_tool_runner_timeout", "timeout_sec": t},
        )
        return {
            "success": False,
            "stdout": "",
            "stderr": "Command timed out",
            "return_code": -1,
            "execution_time": elapsed,
        }
    except OSError:
        elapsed = time.perf_counter() - start
        logger.exception(
            "sandbox_tool_runner_os_error",
            extra={"event": "sandbox_tool_runner_os_error"},
        )
        return {
            "success": False,
            "stdout": "",
            "stderr": "Execution failed",
            "return_code": -1,
            "execution_time": elapsed,
        }
    except Exception:
        elapsed = time.perf_counter() - start
        logger.exception(
            "sandbox_tool_runner_failed",
            extra={"event": "sandbox_tool_runner_failed"},
        )
        return {
            "success": False,
            "stdout": "",
            "stderr": "Command execution failed",
            "return_code": -1,
            "execution_time": elapsed,
        }
