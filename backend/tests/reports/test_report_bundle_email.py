"""R-02 §5.2 — bundle-completion email: template + fire-once/skip-on-failure hook."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.notifications.email_templates import report_bundle_email
from src.reports.generators import ReportData, ReportSummary
from src.reports.report_pipeline import _send_bundle_email_safe

_TENANT = "00000000-0000-0000-0000-000000000001"
_SCAN = "scan-1"
_REPORT = "rep-1"


def test_template_subject_counts_and_safe_links() -> None:
    subject, html, text = report_bundle_email(
        tier="valhalla",
        client="svalbard.ca",
        domain="svalbard.ca",
        counts={"critical": 2, "high": 1, "medium": 0, "low": 0, "info": 3},
        links={
            "Full Report (PDF)": "https://app.example/api/v1/reports/r/download?format=pdf&document=full_report",
            "Bad": "javascript:alert(1)",
        },
    )
    assert subject == "Your Full Surface security report for svalbard.ca is ready"
    assert "javascript:alert(1)" not in html  # unsafe scheme dropped
    assert "Full Report (PDF)" in html
    assert "2 Critical" in html


def _report_data() -> ReportData:
    return ReportData(
        report_id=_REPORT,
        target="svalbard.ca",
        tenant_id=_TENANT,
        summary=ReportSummary(critical=1, high=0, medium=1, low=0, info=0),
        findings=[],
        technologies=[],
    )


def _session(scan: object, report: object, *, added_opts: dict) -> MagicMock:
    async def execute_mock(query: object, *a: object, **k: object) -> MagicMock:
        r = MagicMock()
        qstr = str(query).lower()
        r.scalar_one_or_none.return_value = scan if ("from scans" in qstr or "scans." in qstr) else report
        return r

    async def commit() -> None:
        # capture the options the helper set on the scan
        if getattr(scan, "options", None):
            added_opts.update(scan.options)

    session = MagicMock()
    session.execute = AsyncMock(side_effect=execute_mock)
    session.commit = AsyncMock(side_effect=commit)
    return session


@pytest.mark.asyncio
async def test_sends_once_and_is_idempotent() -> None:
    scan = SimpleNamespace(id=_SCAN, tenant_id=_TENANT, email="owner@svalbard.ca", target_url="svalbard.ca", options={})
    report = SimpleNamespace(report_metadata={"bundle_id": "bundle-9"})
    added: dict = {}
    session = _session(scan, report, added_opts=added)
    with patch("src.notifications.resend.notify_report_bundle_ready", new=AsyncMock(return_value=True)) as mock_send:
        await _send_bundle_email_safe(
            session, tenant_id=_TENANT, scan_id=_SCAN, report_id=_REPORT,
            tier="valhalla", release_status="ready", report_data=_report_data(),
        )
        assert mock_send.await_count == 1
        # second call with the idempotency flag already set → no resend
        scan.options = {"_argus_report_email:bundle-9": True}
        await _send_bundle_email_safe(
            session, tenant_id=_TENANT, scan_id=_SCAN, report_id=_REPORT,
            tier="valhalla", release_status="ready", report_data=_report_data(),
        )
        assert mock_send.await_count == 1  # still once


@pytest.mark.asyncio
async def test_skips_on_generation_failure() -> None:
    scan = SimpleNamespace(id=_SCAN, tenant_id=_TENANT, email="owner@svalbard.ca", target_url="svalbard.ca", options={})
    report = SimpleNamespace(report_metadata={})
    session = _session(scan, report, added_opts={})
    with patch("src.notifications.resend.notify_report_bundle_ready", new=AsyncMock()) as mock_send:
        await _send_bundle_email_safe(
            session, tenant_id=_TENANT, scan_id=_SCAN, report_id=_REPORT,
            tier="valhalla", release_status="failed", report_data=_report_data(),
        )
        mock_send.assert_not_awaited()


@pytest.mark.asyncio
async def test_skips_placeholder_recipient() -> None:
    scan = SimpleNamespace(id=_SCAN, tenant_id=_TENANT, email="unknown@argus.local", target_url="svalbard.ca", options={})
    report = SimpleNamespace(report_metadata={})
    session = _session(scan, report, added_opts={})
    with patch("src.notifications.resend.notify_report_bundle_ready", new=AsyncMock()) as mock_send:
        await _send_bundle_email_safe(
            session, tenant_id=_TENANT, scan_id=_SCAN, report_id=_REPORT,
            tier="valhalla", release_status="ready", report_data=_report_data(),
        )
        mock_send.assert_not_awaited()
