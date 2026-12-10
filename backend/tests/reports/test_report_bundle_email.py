"""R-02 §5.2 — bundle-completion email: template + fire-once/skip-on-failure hook."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from src.notifications.email_templates import report_bundle_email
from src.reports import report_pipeline as rp
from src.reports.generators import ReportData, ReportSummary
from src.reports.report_pipeline import _build_bundle_email_attachments, _send_bundle_email_safe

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


@pytest.mark.asyncio
async def test_skips_operator_report() -> None:
    """F1.7 — a report tagged report_metadata.operator=true never emails the owner."""
    scan = SimpleNamespace(id=_SCAN, tenant_id=_TENANT, email="owner@svalbard.ca", target_url="svalbard.ca", options={})
    report = SimpleNamespace(report_metadata={"operator": True, "bundle_id": "bundle-op"})
    session = _session(scan, report, added_opts={})
    with patch("src.notifications.resend.notify_report_bundle_ready", new=AsyncMock()) as mock_send:
        await _send_bundle_email_safe(
            session, tenant_id=_TENANT, scan_id=_SCAN, report_id=_REPORT,
            tier="valhalla", release_status="ready", report_data=_report_data(),
        )
        mock_send.assert_not_awaited()


# ---------------------------------------------------------------------------
# §5.2 attachments: 3 PDFs + one data ZIP, size-gated, fail-soft to links-only
# ---------------------------------------------------------------------------


_FAKE_BUNDLE = {
    "C_d_2026-01-01_fix-actions.html": b"<html>fix</html>",
    "C_d_2026-01-01_fix-actions.pdf": b"%PDF-1 fix",
    "C_d_2026-01-01_executive-summary.html": b"<html>exec</html>",
    "C_d_2026-01-01_executive-summary.pdf": b"%PDF-1 exec",
    "C_d_2026-01-01_full-report.html": b"<html>full</html>",
    "C_d_2026-01-01_full-report.pdf": b"%PDF-1 full",
    "C_d_2026-01-01_report.json": b"{}",
    "C_d_2026-01-01_report.md": b"# report",
    "C_d_2026-01-01_findings.csv": b"weakness_id,title\n",
}


def _patch_bundle(files: dict) -> tuple:
    return (
        patch("src.reports.ragnarok_bundle.render_ragnarok_bundle", return_value=files),
        patch("src.reports.tier_classifier.classify_for_tier", side_effect=lambda rd, tier: rd),
    )


def test_attachments_three_pdfs_and_one_data_zip() -> None:
    import base64

    p1, p2 = _patch_bundle(_FAKE_BUNDLE)
    with p1, p2:
        att = _build_bundle_email_attachments(
            _report_data(), tier="valhalla", domain="svalbard.ca", date="2026-01-01"
        )
    assert att is not None
    names = [a["filename"] for a in att]
    pdfs = [n for n in names if n.endswith(".pdf")]
    zips = [n for n in names if n.endswith("_data.zip")]
    assert len(pdfs) == 3 and len(zips) == 1
    # every attachment carries valid base64 content
    for a in att:
        base64.b64decode(a["content"], validate=True)


def test_attachments_dropped_when_over_size_cap() -> None:
    p1, p2 = _patch_bundle(_FAKE_BUNDLE)
    # Settings has no override attr → the helper uses the module fallback cap; shrink it.
    with p1, p2, patch.object(rp, "_REPORT_EMAIL_ATTACHMENT_CAP_BYTES", 4):
        att = _build_bundle_email_attachments(
            _report_data(), tier="valhalla", domain="svalbard.ca", date="2026-01-01"
        )
    assert att is None  # falls back to links-only


def test_attachments_none_when_no_pdf_backend() -> None:
    html_only = {n: b for n, b in _FAKE_BUNDLE.items() if not n.endswith(".pdf")}
    p1, p2 = _patch_bundle(html_only)
    with p1, p2:
        att = _build_bundle_email_attachments(
            _report_data(), tier="valhalla", domain="svalbard.ca", date="2026-01-01"
        )
    assert att is None


def test_attachments_disabled_by_setting() -> None:
    p1, p2 = _patch_bundle(_FAKE_BUNDLE)
    # Settings is a frozen pydantic model; swap the module reference for a stand-in
    # that carries the opt-out flag.
    stub = SimpleNamespace(report_email_attachments_enabled=False)
    with p1, p2, patch.object(rp, "settings", stub):
        att = _build_bundle_email_attachments(
            _report_data(), tier="valhalla", domain="svalbard.ca", date="2026-01-01"
        )
    assert att is None


def test_attachments_tier_gate_blocks_off_tier_content() -> None:
    """Security: the email is the only tier-content egress that bypasses the
    download tier gate. A rendered tier that is not the scan's entitled tier must
    NOT be attached (degrades to links-only, which are themselves tier-gated)."""
    p1, p2 = _patch_bundle(_FAKE_BUNDLE)
    with p1, p2:
        # Operator-generated valhalla bundle for a midgard-entitled scan → blocked.
        att = _build_bundle_email_attachments(
            _report_data(),
            tier="valhalla",
            domain="svalbard.ca",
            date="2026-01-01",
            entitled_tier="midgard",
        )
    assert att is None


def test_attachments_allowed_when_tier_matches_entitlement() -> None:
    p1, p2 = _patch_bundle(_FAKE_BUNDLE)
    with p1, p2:
        att = _build_bundle_email_attachments(
            _report_data(),
            tier="valhalla",
            domain="svalbard.ca",
            date="2026-01-01",
            entitled_tier="valhalla",
        )
    assert att is not None
    assert sum(1 for a in att if a["filename"].endswith(".pdf")) == 3
