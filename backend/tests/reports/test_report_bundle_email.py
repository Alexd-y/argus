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


def _session(scan: object, report: object, *, stored: int = 9) -> MagicMock:
    """Mock session dispatching by query: scan lookup, report lookup, the stored-object
    COUNT (returns ``stored``). ``commit`` mutates nothing — the helper sets options on
    the live ``scan`` objects the test inspects directly."""

    async def execute_mock(query: object, *a: object, **k: object) -> MagicMock:
        r = MagicMock()
        qstr = str(query).lower()
        if "count(" in qstr:
            r.scalar_one.return_value = stored
        elif "from scans" in qstr or "scans." in qstr:
            r.scalar_one_or_none.return_value = scan
        else:
            r.scalar_one_or_none.return_value = report
        return r

    session = MagicMock()
    session.execute = AsyncMock(side_effect=execute_mock)
    session.commit = AsyncMock()
    return session


def _scan(**over: object) -> SimpleNamespace:
    base = dict(
        id=_SCAN,
        tenant_id=_TENANT,
        email="owner@svalbard.ca",
        target_url="svalbard.ca",
        scan_profile="deep",  # → valhalla (report_tier_for_scan)
        options={},
    )
    base.update(over)
    return SimpleNamespace(**base)


def _report(**meta: object) -> SimpleNamespace:
    md = {"bundle_id": "bundle-9", "source": "post_scan_complete"}
    md.update(meta)
    return SimpleNamespace(report_metadata=md, tier="valhalla", created_at=None)


def _patch_email_internals(send_ret: tuple = (True, "msg-1")):
    """Patch the heavy email internals so the tests exercise the F6.3 send DECISION."""
    return (
        patch(
            "src.notifications.resend.notify_report_bundle_ready",
            new=AsyncMock(return_value=send_ret),
        ),
        patch(
            "src.reports.ragnarok_context.build_ragnarok_context",
            new=AsyncMock(
                return_value={"clientName": "Svalbard Security", "domain": "svalbard.ca"}
            ),
        ),
        patch(
            "src.reports.report_pipeline._stored_bundle_email_attachments",
            new=AsyncMock(return_value=[{"filename": f"f{i}", "content": "x"} for i in range(4)]),
        ),
    )


@pytest.mark.asyncio
async def test_sends_once_on_tier_and_is_idempotent() -> None:
    scan, report = _scan(), _report()
    session = _session(scan, report)
    m_send, m_ctx, m_att = _patch_email_internals()
    with m_send as mock_send, m_ctx, m_att:
        await _send_bundle_email_safe(
            session,
            tenant_id=_TENANT,
            scan_id=_SCAN,
            report_id=_REPORT,
            tier="valhalla",
            release_status="ready",
            report_data=_report_data(),
        )
        assert mock_send.await_count == 1
        # the idempotency header is the (scan, bundle) marker key
        assert mock_send.await_args.kwargs["idempotency_key"] == f"report-email:{_SCAN}:bundle-9"
        # the marker is now 'sent' → a second call does not resend
        assert scan.options[f"report-email:{_SCAN}:bundle-9"]["state"] == "sent"
        await _send_bundle_email_safe(
            session,
            tenant_id=_TENANT,
            scan_id=_SCAN,
            report_id=_REPORT,
            tier="valhalla",
            release_status="ready",
            report_data=_report_data(),
        )
        assert mock_send.await_count == 1  # still once


@pytest.mark.asyncio
async def test_failure_leaves_marker_retryable() -> None:
    scan, report = _scan(), _report()
    session = _session(scan, report)
    m_send, m_ctx, m_att = _patch_email_internals(send_ret=(False, None))
    with m_send as mock_send, m_ctx, m_att:
        await _send_bundle_email_safe(
            session,
            tenant_id=_TENANT,
            scan_id=_SCAN,
            report_id=_REPORT,
            tier="valhalla",
            release_status="ready",
            report_data=_report_data(),
        )
        assert mock_send.await_count == 1
        # provider failure → marker cleared so a retry can resend
        assert f"report-email:{_SCAN}:bundle-9" not in scan.options


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["draft", "failed", "processing"])
async def test_skips_non_ready(status: str) -> None:
    scan, report = _scan(), _report()
    session = _session(scan, report)
    m_send, m_ctx, m_att = _patch_email_internals()
    with m_send as mock_send, m_ctx, m_att:
        await _send_bundle_email_safe(
            session,
            tenant_id=_TENANT,
            scan_id=_SCAN,
            report_id=_REPORT,
            tier="valhalla",
            release_status=status,
            report_data=_report_data(),
        )
        mock_send.assert_not_awaited()


@pytest.mark.asyncio
async def test_skips_off_tier() -> None:
    """REAL-PIPE-12 — a valhalla render for a quick (midgard) scan never emails."""
    scan, report = _scan(scan_profile="quick"), _report(bundle_id="b-off")
    session = _session(scan, report)
    m_send, m_ctx, m_att = _patch_email_internals()
    with m_send as mock_send, m_ctx, m_att:
        await _send_bundle_email_safe(
            session,
            tenant_id=_TENANT,
            scan_id=_SCAN,
            report_id=_REPORT,
            tier="valhalla",
            release_status="ready",
            report_data=_report_data(),
        )
        mock_send.assert_not_awaited()


@pytest.mark.asyncio
async def test_skips_when_not_post_scan_source() -> None:
    """REAL-PIPE-12 — an ad-hoc single-report generation (no post_scan_complete source)
    does not email the owner."""
    scan = _scan()
    report = SimpleNamespace(report_metadata={"bundle_id": "b1"}, tier="valhalla", created_at=None)
    session = _session(scan, report)
    m_send, m_ctx, m_att = _patch_email_internals()
    with m_send as mock_send, m_ctx, m_att:
        await _send_bundle_email_safe(
            session,
            tenant_id=_TENANT,
            scan_id=_SCAN,
            report_id=_REPORT,
            tier="valhalla",
            release_status="ready",
            report_data=_report_data(),
        )
        mock_send.assert_not_awaited()


@pytest.mark.asyncio
async def test_skips_incomplete_bundle() -> None:
    scan, report = _scan(), _report()
    session = _session(scan, report, stored=6)  # < 9 stored objects
    m_send, m_ctx, m_att = _patch_email_internals()
    with m_send as mock_send, m_ctx, m_att:
        await _send_bundle_email_safe(
            session,
            tenant_id=_TENANT,
            scan_id=_SCAN,
            report_id=_REPORT,
            tier="valhalla",
            release_status="ready",
            report_data=_report_data(),
        )
        mock_send.assert_not_awaited()


@pytest.mark.asyncio
async def test_skips_placeholder_recipient() -> None:
    scan, report = _scan(email="unknown@argus.local"), _report()
    session = _session(scan, report)
    m_send, m_ctx, m_att = _patch_email_internals()
    with m_send as mock_send, m_ctx, m_att:
        await _send_bundle_email_safe(
            session,
            tenant_id=_TENANT,
            scan_id=_SCAN,
            report_id=_REPORT,
            tier="valhalla",
            release_status="ready",
            report_data=_report_data(),
        )
        mock_send.assert_not_awaited()


@pytest.mark.asyncio
async def test_skips_operator_report_without_optin() -> None:
    """F1.7 — a report tagged operator=true never emails unless notify_customer=true."""
    scan = _scan()
    report = SimpleNamespace(
        report_metadata={
            "operator": True,
            "bundle_id": "bundle-op",
            "source": "post_scan_complete",
        },
        tier="valhalla",
        created_at=None,
    )
    session = _session(scan, report)
    m_send, m_ctx, m_att = _patch_email_internals()
    with m_send as mock_send, m_ctx, m_att:
        await _send_bundle_email_safe(
            session,
            tenant_id=_TENANT,
            scan_id=_SCAN,
            report_id=_REPORT,
            tier="valhalla",
            release_status="ready",
            report_data=_report_data(),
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
