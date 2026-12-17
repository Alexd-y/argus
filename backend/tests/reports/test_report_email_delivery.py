"""F6.3/F6.4/F6.5 — signed links, Resend idempotency header + attachment timeout,
and the bundle-email content (brand with ø, Inter, attachment sentence, client)."""

from __future__ import annotations

import pytest
from src.core.config import settings
from src.notifications import resend as resend_mod
from src.notifications.email_templates import report_bundle_email
from src.reports import signed_links


# --- F6.4 signed links -----------------------------------------------------------
def test_sign_verify_roundtrip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "report_link_signing_key", "s3cr3t-key")
    sig = signed_links.sign_report_link("scan-1", "full_report", "pdf", 2000000000)
    assert signed_links.verify_report_link(
        "scan-1", "full_report", "pdf", 2000000000, sig, now=1000
    )


def test_verify_rejects_tamper_and_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "report_link_signing_key", "s3cr3t-key")
    sig = signed_links.sign_report_link("scan-1", "full_report", "pdf", 2000000000)
    # tampered document
    assert not signed_links.verify_report_link(
        "scan-1", "fix_actions", "pdf", 2000000000, sig, now=1000
    )
    # expired (exp < now)
    assert not signed_links.verify_report_link("scan-1", "full_report", "pdf", 100, sig, now=200)
    # bad signature
    assert not signed_links.verify_report_link(
        "scan-1", "full_report", "pdf", 2000000000, "deadbeef", now=1000
    )


def test_verify_false_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "report_link_signing_key", "")
    assert not signed_links.signing_configured()
    assert not signed_links.verify_report_link("s", "full_report", "pdf", 2**31, "x", now=1)


def test_signed_url_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "report_link_signing_key", "k")
    url = signed_links.build_signed_document_url(
        "https://app.x", "scan-9", "full_report", "pdf", 2000000000
    )
    assert url.startswith("https://app.x/api/scans/scan-9/report?")
    assert "sig=" in url and "exp=2000000000" in url and "document=full_report" in url
    # no internal/authenticated path, no storage host
    assert "/api/v1/reports" not in url and "X-Amz-" not in url and "minio" not in url


# --- F6.4 link building + F6.5 note ----------------------------------------------
def test_bundle_email_links_signed(monkeypatch: pytest.MonkeyPatch) -> None:
    from src.reports.report_pipeline import _bundle_email_links

    monkeypatch.setattr(settings, "public_report_base_url", "https://app.x")
    monkeypatch.setattr(settings, "report_link_signing_key", "k")
    links, expiry = _bundle_email_links(scan_id="scan-1")
    assert set(links) == {
        "Fix Actions (PDF)",
        "Executive Summary (PDF)",
        "Full Report (PDF)",
        "View results online",
    }
    assert links["View results online"] == "https://app.x/scan/scan-1#downloads"
    assert all("/api/scans/scan-1/report?" in links[k] for k in links if k != "View results online")
    assert expiry is not None


def test_bundle_email_links_unsigned_has_only_deep_link(monkeypatch: pytest.MonkeyPatch) -> None:
    from src.reports.report_pipeline import _bundle_email_links

    monkeypatch.setattr(settings, "public_report_base_url", "https://app.x")
    monkeypatch.setattr(settings, "report_link_signing_key", "")
    links, expiry = _bundle_email_links(scan_id="scan-1")
    # No dead document links when signing is unavailable — only the working deep link.
    assert list(links) == ["View results online"]
    assert expiry is None


def test_attachment_note() -> None:
    from src.reports.report_pipeline import _bundle_email_attachment_note

    with_att = _bundle_email_attachment_note([{"filename": "a"}], expiry_date="2026-12-31")
    assert "three PDF reports" in with_att and "data ZIP" in with_att
    assert "expire on 2026-12-31" in with_att
    no_att = _bundle_email_attachment_note(None, expiry_date=None)
    assert "through the links" in no_att


# --- F6.5 content ----------------------------------------------------------------
def test_bundle_email_content(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "report_brand_product", "Ragnarøk")
    monkeypatch.setattr(settings, "report_brand_company", "Svalbard Security")
    subject, html, text = report_bundle_email(
        tier="valhalla",
        client="Acme Corp",
        domain="acme.test",
        counts={"critical": 1, "high": 0, "medium": 2, "low": 0, "info": 0},
        links={"Full Report (PDF)": "https://app.x/api/scans/s/report?sig=1"},
        attachment_note="Attached: your three PDF reports and a data ZIP. Links expire on 2026-12-31.",
    )
    assert subject == "Your Full Surface security report for acme.test is ready"
    assert "Inter" in html  # Inter in the font stack (EXP-EMAIL-12)
    assert "Ragnarøk by Svalbard Security" in html  # brand with ø, from settings
    assert "Acme Corp" in html and "prepared for" in html  # client shown
    assert "three PDF reports" in html and "expire on 2026-12-31" in html
    assert "Acme Corp" in text and "three PDF reports" in text


# --- F6.3/REAL-PIPE-08 HTTP semantics: idempotency header + attachment timeout ----
class _CaptureResp:
    status_code = 200

    def json(self) -> dict:
        return {"id": "resend-msg-123"}


class _CaptureClient:
    last: dict = {}

    def __init__(self, **kwargs: object) -> None:
        _CaptureClient.last = {"init": kwargs}

    async def __aenter__(self) -> "_CaptureClient":
        return self

    async def __aexit__(self, *_a: object) -> bool:
        return False

    async def post(self, url: str, **kwargs: object) -> _CaptureResp:
        _CaptureClient.last.update({"url": url, **kwargs})
        return _CaptureResp()


@pytest.mark.asyncio
async def test_bundle_email_posts_with_idempotency_and_attachment_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "resend_api_key", "re_test")
    monkeypatch.setattr(resend_mod.httpx, "AsyncClient", _CaptureClient)
    attachments = [{"filename": f"f{i}.pdf", "content": "eA=="} for i in range(3)]
    attachments.append({"filename": "data.zip", "content": "eA=="})
    ok, msg_id = await resend_mod.notify_report_bundle_ready(
        to_email="owner@acme.test",
        tier="valhalla",
        domain="acme.test",
        client="Acme Corp",
        scan_id="scan-1",
        report_id="rep-1",
        counts={"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
        attachments=attachments,
        links={"View results online": "https://app.x/scan/scan-1#downloads"},
        attachment_note="Attached: 3 PDFs + data ZIP.",
        idempotency_key="report-email:scan-1:bundle-1",
    )
    assert ok is True and msg_id == "resend-msg-123"
    cap = _CaptureClient.last
    # idempotency header forwarded to Resend
    assert cap["headers"]["Idempotency-Key"] == "report-email:scan-1:bundle-1"
    # four attachments in the payload
    assert len(cap["json"]["attachments"]) == 4
    # 60 s timeout because attachments are present (REAL-PIPE-08)
    assert cap["init"]["timeout"] == resend_mod._ATTACHMENT_TIMEOUT


@pytest.mark.asyncio
async def test_no_attachment_uses_short_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "resend_api_key", "re_test")
    monkeypatch.setattr(resend_mod.httpx, "AsyncClient", _CaptureClient)
    await resend_mod.send_email("a@b.test", "s", "<p>h</p>", idempotency_key="k")
    assert _CaptureClient.last["init"]["timeout"] == resend_mod._TIMEOUT
    assert _CaptureClient.last["headers"]["Idempotency-Key"] == "k"
