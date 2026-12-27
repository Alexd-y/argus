"""RPT-006 — Report pipeline helpers, Celery task/route, mocked pipeline run."""

from __future__ import annotations

import inspect
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from src.reports.generators import VALHALLA_SECTIONS_CSV_FORMAT
from src.reports.report_pipeline import (
    normalize_generation_formats,
    run_generate_report_pipeline,
    safe_report_task_error_message,
)


class TestRpt006FormatNormalization:
    def test_explicit_formats_filtered(self) -> None:
        assert normalize_generation_formats(["HTML", "pdf", "bad"], None) == [
            "html",
            "pdf",
        ]

    def test_explicit_empty_uses_default(self) -> None:
        out = normalize_generation_formats([], None)
        assert set(out) == {"html", "json", "csv", "pdf", "md", "xml"}

    def test_requested_list(self) -> None:
        assert normalize_generation_formats(None, ["json"]) == ["json"]

    def test_requested_dict_formats_key(self) -> None:
        assert normalize_generation_formats(None, {"formats": ["csv", "html"]}) == [
            "csv",
            "html",
        ]

    def test_safe_error_truncates(self) -> None:
        long = "x" * 600
        s = safe_report_task_error_message(ValueError(long))
        assert len(s) <= 480


class TestRpt006CeleryRegistration:
    def test_generate_report_task_registered_and_routed(self) -> None:
        import src.tasks  # noqa: F401 — register tasks
        from src.celery_app import app as celery_app

        assert "argus.generate_report" in celery_app.tasks
        routes = celery_app.conf.task_routes or {}
        assert routes.get("argus.generate_report", {}).get("queue") == "argus.reports"
        assert "argus.generate_all_reports" in celery_app.tasks
        assert routes.get("argus.generate_all_reports", {}).get("queue") == "argus.reports"


class TestFH06GenerateReportTaskArgContract:
    """F-H06: lock the positional-argument contract of ``argus.generate_report``.

    The HTTP routers enqueue the task with *positional* args
    (``.delay(report_id, tenant_id, scan_id[, formats])``). If the task
    signature is ever reordered without updating those call sites, the wrong
    values would silently land in the wrong parameters (e.g. tenant_id used as
    scan_id) — a cross-tenant data-integrity hazard that no functional test
    would catch because Celery binds positionally. These asserts fail loudly on
    any drift so the call sites must be revisited.
    """

    def test_positional_parameter_order_is_frozen(self) -> None:
        from src.tasks import generate_report_task

        params = list(inspect.signature(generate_report_task.run).parameters)
        assert params == [
            "report_id",
            "tenant_id",
            "scan_id",
            "formats",
            "include_minio",
        ]

    def test_scans_router_positional_call_binds_expected_params(self) -> None:
        """scans.py: ``.delay(report_id, tenant_id, scan_id, formats)``."""
        from src.tasks import generate_report_task

        bound = inspect.signature(generate_report_task.run).bind(
            "report-123", "tenant-abc", "scan-xyz", ["html", "pdf"]
        )
        bound.apply_defaults()
        assert bound.arguments["report_id"] == "report-123"
        assert bound.arguments["tenant_id"] == "tenant-abc"
        assert bound.arguments["scan_id"] == "scan-xyz"
        assert bound.arguments["formats"] == ["html", "pdf"]
        assert bound.arguments["include_minio"] is True

    def test_admin_reports_router_positional_call_binds_expected_params(self) -> None:
        """admin_reports.py: ``.delay(report_id, tenant_id, scan_id)`` (no formats)."""
        from src.tasks import generate_report_task

        bound = inspect.signature(generate_report_task.run).bind("report-123", "tenant-abc", None)
        bound.apply_defaults()
        assert bound.arguments["report_id"] == "report-123"
        assert bound.arguments["tenant_id"] == "tenant-abc"
        assert bound.arguments["scan_id"] is None
        assert bound.arguments["formats"] is None


class _EmptyScalars:
    """Minimal ``Result.scalars()`` stand-in: an empty result set."""

    def all(self) -> list:
        return []

    def first(self) -> None:
        return None


class ExecScalar:
    def __init__(self, scalar: object) -> None:
        self._scalar = scalar

    def scalar_one_or_none(self) -> object:
        return self._scalar

    def scalars(self) -> _EmptyScalars:
        # Wave 4: the artifact-ledger collect queries use ``.scalars().all()``; return
        # an empty set so the ledger sees no stored artifacts (empty, non-blocking).
        return _EmptyScalars()


def _report_then_empty(report: object):
    """``session.execute`` side_effect: the Report on the first call, empty after.

    Robust to the variable number of DB calls the pipeline makes — canonical-snapshot
    ReportObject upserts, the Wave-4 artifact-ledger collect/persist, and status updates
    (upsert selects treat None as "insert"; updates ignore the result). Replaces the
    brittle fixed-length ``side_effect`` lists that broke whenever the pipeline grew a
    new query.
    """
    state = {"n": 0}

    def _exec(*_a: object, **_k: object) -> ExecScalar:
        state["n"] += 1
        return ExecScalar(report) if state["n"] == 1 else ExecScalar(None)

    return _exec


@pytest.mark.asyncio
async def test_run_generate_report_pipeline_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import src.reports.report_pipeline as rp
    from src.reports.data_collector import ScanReportData
    from src.services.reporting import ReportContextBuildResult

    report = SimpleNamespace(
        id="rep-a",
        tenant_id="ten-a",
        scan_id="scan-a",
        tier="midgard",
        requested_formats=None,
    )

    built = ReportContextBuildResult(
        scan_report_data=ScanReportData(scan_id="scan-a", tenant_id="ten-a", findings=[]),
        template_context={},
        ai_section_results={"executive_summary": {"status": "ok", "text": "summary text"}},
    )

    async def fake_build_context(self, session, tenant_id, scan_id, tier, **kwargs):
        return built

    monkeypatch.setattr(rp.ReportGenerator, "build_context", fake_build_context)
    monkeypatch.setattr(rp, "generate_html", lambda *args, **kwargs: b"<html/>")

    upload_keys: list[str | None] = []

    def fake_upload(*_a, **_kw) -> str:
        upload_keys.append("ok")
        return "ten-a/scan-a/reports/midgard/rep-a.html"

    # This test pins the base format/upload mechanics; the orthogonal canonical-snapshot
    # bundle (its own tests) would otherwise add canonical_* formats to the result.
    monkeypatch.setattr(rp.settings, "canonical_report_snapshot_enabled", False)

    session = MagicMock()
    session.execute = AsyncMock(side_effect=_report_then_empty(report))
    session.commit = AsyncMock()

    out = await run_generate_report_pipeline(
        session,
        report_id="rep-a",
        tenant_id="ten-a",
        scan_id_hint=None,
        formats=["html"],
        upload_fn=fake_upload,
        ensure_bucket_fn=lambda: True,
        redis_client=MagicMock(),
    )

    assert out["status"] == "completed"
    assert out["formats"] == ["html"]
    assert upload_keys == ["ok"]
    assert session.commit.await_count >= 2


@pytest.mark.asyncio
async def test_run_generate_report_not_found() -> None:
    session = MagicMock()
    session.execute = AsyncMock(return_value=ExecScalar(None))
    session.commit = AsyncMock()

    out = await run_generate_report_pipeline(
        session,
        report_id="missing",
        tenant_id="ten-a",
        scan_id_hint=None,
        formats=["html"],
        upload_fn=lambda *a, **k: "x",
        ensure_bucket_fn=lambda: True,
    )

    assert out["status"] == "failed"
    assert out.get("error") == "Report not found"


@pytest.mark.asyncio
async def test_run_generate_report_pipeline_valhalla_csv_uploads_valhalla_sections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """VHL-005: Valhalla tier + csv also uploads ``{report_id}.valhalla_sections.csv``."""
    import src.reports.report_pipeline as rp
    from src.reports.data_collector import ScanReportData
    from src.reports.valhalla_report_context import ValhallaReportContext
    from src.services.reporting import ReportContextBuildResult

    report = SimpleNamespace(
        id="rep-v",
        tenant_id="ten-v",
        scan_id="scan-v",
        tier="valhalla",
        requested_formats=None,
    )
    vctx = ValhallaReportContext().model_dump(mode="json")
    built = ReportContextBuildResult(
        scan_report_data=ScanReportData(scan_id="scan-v", tenant_id="ten-v", findings=[]),
        template_context={
            "tier": "valhalla",
            "valhalla_context": vctx,
            "scan_artifacts": {"status": "skipped", "phase_blocks": []},
            "ai_sections": {},
            "recon_summary": {},
        },
        ai_section_results={},
    )

    async def fake_build_context(self, session, tenant_id, scan_id, tier, **kwargs):
        return built

    monkeypatch.setattr(rp.ReportGenerator, "build_context", fake_build_context)
    monkeypatch.setattr(rp, "generate_csv", lambda *a, **k: b"a,b\n")

    upload_calls: list[tuple[str, ...]] = []

    def fake_upload(_tenant, _scan, _tier, rid, fmt, data, *, content_type) -> str:
        upload_calls.append((rid, fmt, len(data)))
        return f"ten-v/scan-v/reports/valhalla/{rid}.{fmt}"

    # The Valhalla+CSV path upserts several companion objects (valhalla_sections,
    # technologies, outdated_components, tool_health, export_validation) plus status
    # updates, so the number of session.execute() calls is not fixed. Return the report
    # on the first call and a no-op ExecScalar(None) for every subsequent query/update
    # (upsert selects treat None as "insert"; status updates ignore the result).
    call_count = {"n": 0}

    def _exec(*_a: object, **_k: object) -> ExecScalar:
        call_count["n"] += 1
        return ExecScalar(report) if call_count["n"] == 1 else ExecScalar(None)

    # Pin the Valhalla CSV-companion mechanics; the orthogonal release gate (empty mock
    # scan → honest draft), canonical bundle and LLM remediation have their own tests.
    monkeypatch.setattr(rp.settings, "canonical_report_snapshot_enabled", False)
    monkeypatch.setattr(rp.settings, "valhalla_release_blockers_enabled", False)
    monkeypatch.setattr(rp.settings, "valhalla_llm_remediation_enabled", False)

    # Pin the orthogonal tenant product-tier clamp: the fake session has no
    # Subscription row, so ``resolve_product_tier`` conservatively resolves
    # "free" and would clamp valhalla → midgard before the pipeline mechanics
    # under test run. Quota clamping has its own tests (src/quota/tier.py).
    import src.quota.tier as _quota_tier

    async def _no_clamp(_session, _tenant_id, requested):
        return requested

    monkeypatch.setattr(_quota_tier, "clamp_report_tier_str", _no_clamp)

    session = MagicMock()
    session.execute = AsyncMock(side_effect=_exec)
    session.commit = AsyncMock()

    out = await run_generate_report_pipeline(
        session,
        report_id="rep-v",
        tenant_id="ten-v",
        scan_id_hint=None,
        formats=["csv"],
        upload_fn=fake_upload,
        ensure_bucket_fn=lambda: True,
        redis_client=MagicMock(),
    )

    assert out["status"] == "completed"
    fmts = {c[1] for c in upload_calls}
    assert "csv" in fmts
    assert VALHALLA_SECTIONS_CSV_FORMAT in fmts
    assert out["object_keys"]["csv"]
    assert out["object_keys"][VALHALLA_SECTIONS_CSV_FORMAT]


@pytest.mark.asyncio
async def test_run_generate_report_pipeline_validation_failure_skips_upload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import src.reports.report_pipeline as rp
    from src.reports.data_collector import ScanReportData
    from src.reports.report_data_validation import ReportDataValidationResult
    from src.services.reporting import ReportContextBuildResult

    report = SimpleNamespace(
        id="rep-val",
        tenant_id="ten-a",
        scan_id="scan-a",
        tier="midgard",
        requested_formats=None,
    )
    built = ReportContextBuildResult(
        scan_report_data=ScanReportData(scan_id="scan-a", tenant_id="ten-a", findings=[]),
        template_context={},
        ai_section_results={"executive_summary": {"status": "ok", "text": "summary text"}},
    )

    async def fake_build_context(self, session, tenant_id, scan_id, tier, **kwargs):
        return built

    monkeypatch.setattr(rp.ReportGenerator, "build_context", fake_build_context)
    upload_called: list[bool] = []

    def fake_upload(*_a, **_kw) -> str:
        upload_called.append(True)
        return "k"

    monkeypatch.setattr(
        rp,
        "validate_report_data",
        lambda *a, **k: ReportDataValidationResult(ok=False, reason_codes=["unit_test"]),
    )

    # The pipeline's query count is not fixed (scan-id resolution, the §2
    # product-tier clamp, status updates); return the report on the first call
    # and a no-op ExecScalar(None) afterwards — the brittle fixed-length
    # side_effect list broke whenever the pipeline grew a query
    # (StopAsyncIteration → generic generation_failed).
    session = MagicMock()
    session.execute = AsyncMock(side_effect=_report_then_empty(report))
    session.commit = AsyncMock()

    out = await run_generate_report_pipeline(
        session,
        report_id="rep-val",
        tenant_id="ten-a",
        scan_id_hint=None,
        formats=["html"],
        upload_fn=fake_upload,
        ensure_bucket_fn=lambda: True,
        redis_client=MagicMock(),
    )

    assert out["status"] == "failed"
    assert out.get("error") == "validation_failed"
    assert upload_called == []


@pytest.mark.asyncio
async def test_run_generate_report_pipeline_success_emits_structured_completion_log(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RPT-001: completion path logs one INFO event with operator-safe structured ``extra``."""
    import src.reports.report_pipeline as rp
    from src.reports.data_collector import ScanReportData
    from src.services.reporting import ReportContextBuildResult

    report = SimpleNamespace(
        id="rep-log",
        tenant_id="ten-log",
        scan_id="scan-log",
        tier="midgard",
        requested_formats=None,
    )
    built = ReportContextBuildResult(
        scan_report_data=ScanReportData(scan_id="scan-log", tenant_id="ten-log", findings=[]),
        template_context={
            "report_quality": {
                "coverage_label": "full",
                "tool_health": "healthy",
                "warnings": ["w1", "w2"],
            },
        },
        ai_section_results={"executive_summary": {"status": "ok", "text": "summary text"}},
    )

    async def fake_build_context(self, session, tenant_id, scan_id, tier, **kwargs):
        return built

    monkeypatch.setattr(rp.ReportGenerator, "build_context", fake_build_context)
    monkeypatch.setattr(rp, "generate_html", lambda *args, **kwargs: b"<html/>")

    # Pin the completion-log mechanics; the orthogonal canonical-snapshot bundle would
    # otherwise inflate formats_n beyond the single requested format.
    monkeypatch.setattr(rp.settings, "canonical_report_snapshot_enabled", False)

    session = MagicMock()
    session.execute = AsyncMock(side_effect=_report_then_empty(report))
    session.commit = AsyncMock()

    with caplog.at_level(logging.INFO, logger="src.reports.report_pipeline"):
        out = await run_generate_report_pipeline(
            session,
            report_id="rep-log",
            tenant_id="ten-log",
            scan_id_hint=None,
            formats=["html"],
            upload_fn=lambda *a, **k: "ten-log/scan-log/reports/midgard/rep-log.html",
            ensure_bucket_fn=lambda: True,
            redis_client=MagicMock(),
        )

    assert out["status"] == "completed"
    rec = next(r for r in caplog.records if r.getMessage() == "report_generation_completed")
    assert getattr(rec, "event", None) == "report_generation_completed"
    assert getattr(rec, "report_id", None) == "rep-log"
    assert getattr(rec, "tenant_id", None) == "ten-log"
    assert getattr(rec, "scan_id", None) == "scan-log"
    assert getattr(rec, "tier", None) == "midgard"
    assert getattr(rec, "formats_n", None) == 1
    assert getattr(rec, "coverage_label", None) == "full"
    assert getattr(rec, "tool_health", None) == "healthy"
    assert getattr(rec, "warnings_n", None) == 2
    assert getattr(rec, "full_valhalla", None) is None


@pytest.mark.asyncio
async def test_run_generate_report_pipeline_valhalla_completion_log_includes_full_flag(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """RPT-001: Valhalla completion log carries ``full_valhalla`` when present in template context."""
    import src.reports.report_pipeline as rp
    from src.reports.data_collector import ScanReportData
    from src.reports.valhalla_report_context import ValhallaReportContext
    from src.services.reporting import ReportContextBuildResult

    report = SimpleNamespace(
        id="rep-vlog",
        tenant_id="ten-v",
        scan_id="scan-v",
        tier="valhalla",
        requested_formats=None,
    )
    vctx = ValhallaReportContext(full_valhalla=True).model_dump(mode="json")
    built = ReportContextBuildResult(
        scan_report_data=ScanReportData(scan_id="scan-v", tenant_id="ten-v", findings=[]),
        template_context={
            "tier": "valhalla",
            "valhalla_context": vctx,
            "report_quality": {
                "coverage_label": "partial",
                "tool_health": "healthy",
                "warnings": [],
            },
            "scan_artifacts": {"status": "skipped", "phase_blocks": []},
            "ai_sections": {},
            "recon_summary": {},
        },
        ai_section_results={},
    )

    async def fake_build_context(self, session, tenant_id, scan_id, tier, **kwargs):
        return built

    monkeypatch.setattr(rp.ReportGenerator, "build_context", fake_build_context)
    monkeypatch.setattr(rp, "generate_html", lambda *args, **kwargs: b"<html/>")

    # Pin the Valhalla completion-log mechanics; the orthogonal release gate (empty mock
    # scan → honest draft), canonical bundle and LLM remediation have their own tests.
    monkeypatch.setattr(rp.settings, "canonical_report_snapshot_enabled", False)
    monkeypatch.setattr(rp.settings, "valhalla_release_blockers_enabled", False)
    monkeypatch.setattr(rp.settings, "valhalla_llm_remediation_enabled", False)

    # Pin the orthogonal tenant product-tier clamp: the fake session has no
    # Subscription row, so ``resolve_product_tier`` conservatively resolves
    # "free" and would clamp valhalla → midgard before the pipeline mechanics
    # under test run. Quota clamping has its own tests (src/quota/tier.py).
    import src.quota.tier as _quota_tier

    async def _no_clamp(_session, _tenant_id, requested):
        return requested

    monkeypatch.setattr(_quota_tier, "clamp_report_tier_str", _no_clamp)

    session = MagicMock()
    session.execute = AsyncMock(side_effect=_report_then_empty(report))
    session.commit = AsyncMock()

    with caplog.at_level(logging.INFO, logger="src.reports.report_pipeline"):
        out = await run_generate_report_pipeline(
            session,
            report_id="rep-vlog",
            tenant_id="ten-v",
            scan_id_hint=None,
            formats=["html"],
            upload_fn=lambda *a, **k: "k",
            ensure_bucket_fn=lambda: True,
            redis_client=MagicMock(),
        )

    assert out["status"] == "completed"
    rec = next(r for r in caplog.records if r.getMessage() == "report_generation_completed")
    assert getattr(rec, "tier", None) == "valhalla"
    assert getattr(rec, "full_valhalla", None) is True
    assert getattr(rec, "warnings_n", None) == 0
