"""Resend transactional email client (Block 4.7).

Thin async wrapper over the Resend HTTP API (https://resend.com/docs). Gated on
``settings.resend_api_key`` — when unset, sending is a logged no-op so
non-production environments never attempt delivery. Never raises: delivery
failures are logged and reported via the boolean return so callers (e.g. the
reporting phase) are never broken by email problems.
"""

from __future__ import annotations

import logging

import httpx

from src.core.config import settings
from src.notifications.email_templates import (
    purchase_confirmation_email,
    quota_low_email,
    report_bundle_email,
    report_ready_email,
)

logger = logging.getLogger(__name__)

_RESEND_ENDPOINT = "https://api.resend.com/emails"
_TIMEOUT = 10.0
#: §5.2 / REAL-PIPE-08 — a bundle email carries three PDFs plus a data ZIP (up to
#: ~35 MB base64); the 10 s per-operation timeout is too tight for that upload, so
#: requests WITH attachments get a longer budget.
_ATTACHMENT_TIMEOUT = 60.0


def _report_view_url(scan_id: str) -> str:
    base = (settings.public_report_base_url or settings.vercel_frontend_url or "").rstrip("/")
    return f"{base}/scan/{scan_id}" if base else f"/scan/{scan_id}"


def _buy_url() -> str:
    base = (settings.public_report_base_url or settings.vercel_frontend_url or "").rstrip("/")
    return f"{base}/?buy=1" if base else "/?buy=1"


async def _post_email(
    to: str,
    subject: str,
    html: str,
    *,
    text: str | None = None,
    attachments: list[dict[str, str]] | None = None,
    idempotency_key: str | None = None,
    timeout: float | None = None,
) -> tuple[bool, str | None]:
    """POST one email to Resend. Returns ``(accepted, message_id)``.

    ``(False, None)`` (never raises) when Resend is not configured or the API
    rejects the request, so callers can fire-and-forget without breaking their
    flow. ``idempotency_key`` is sent as Resend's ``Idempotency-Key`` header so a
    safe retry of the same bundle cannot double-send (§5.2).
    """
    to = (to or "").strip()
    if not settings.resend_api_key:
        logger.info("resend_disabled", extra={"event": "resend_disabled", "reason": "no_api_key"})
        return False, None
    if not to or "@" not in to:
        logger.warning("resend_invalid_recipient", extra={"event": "resend_invalid_recipient"})
        return False, None

    payload: dict[str, object] = {
        "from": settings.resend_from_email,
        "to": [to],
        "subject": subject,
        "html": html,
    }
    if text:
        payload["text"] = text
    if attachments:
        payload["attachments"] = attachments

    headers = {
        "Authorization": f"Bearer {settings.resend_api_key}",
        "Content-Type": "application/json",
    }
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key

    budget = timeout if timeout is not None else (_ATTACHMENT_TIMEOUT if attachments else _TIMEOUT)
    try:
        async with httpx.AsyncClient(timeout=budget) as client:
            resp = await client.post(_RESEND_ENDPOINT, headers=headers, json=payload)
    except httpx.HTTPError as exc:
        logger.warning(
            "resend_send_failed", extra={"event": "resend_send_failed", "error": str(exc)}
        )
        return False, None

    if resp.status_code >= 400:
        # Never log the response body verbatim (may echo the API key context).
        logger.warning(
            "resend_send_rejected",
            extra={"event": "resend_send_rejected", "status_code": resp.status_code},
        )
        return False, None
    message_id: str | None = None
    try:
        body = resp.json()
        if isinstance(body, dict):
            message_id = body.get("id") or None
    except Exception:  # noqa: BLE001 — a missing/garbled id does not fail an accepted send
        message_id = None
    logger.info(
        "resend_send_ok",
        extra={"event": "resend_send_ok", "status_code": resp.status_code},
    )
    return True, message_id


async def send_email(
    to: str,
    subject: str,
    html: str,
    *,
    text: str | None = None,
    attachments: list[dict[str, str]] | None = None,
    idempotency_key: str | None = None,
    timeout: float | None = None,
) -> bool:
    """Send one email via Resend. Returns True on accepted delivery.

    Thin bool wrapper over :func:`_post_email` for callers that do not need the
    provider message id. ``attachments`` is a list of Resend attachment objects
    (``{"filename": str, "content": <base64 str>}``) forwarded verbatim.
    """
    ok, _ = await _post_email(
        to,
        subject,
        html,
        text=text,
        attachments=attachments,
        idempotency_key=idempotency_key,
        timeout=timeout,
    )
    return ok


async def notify_report_ready(*, to_email: str | None, target: str, scan_id: str) -> bool:
    """Send the 'report ready' email for a completed scan (fire-and-forget)."""
    if not to_email:
        return False
    subject, html, text = report_ready_email(target, scan_id, _report_view_url(scan_id))
    return await send_email(to_email, subject, html, text=text)


def _bundle_links(*, scan_id: str, report_id: str) -> dict[str, str]:
    """Absolute links to the three document PDFs + the results page (§5.2)."""
    base = (settings.public_report_base_url or settings.vercel_frontend_url or "").rstrip("/")
    if not base:
        return {}
    dl = f"{base}/api/v1/reports/{report_id}/download?format=pdf&document="
    return {
        "Fix Actions (PDF)": f"{dl}fix_actions",
        "Executive Summary (PDF)": f"{dl}executive_summary",
        "Full Report (PDF)": f"{dl}full_report",
        "View results online": f"{base}/scan/{scan_id}",
    }


async def notify_report_bundle_ready(
    *,
    to_email: str | None,
    tier: str,
    domain: str,
    client: str,
    scan_id: str,
    report_id: str,
    counts: dict[str, int],
    attachments: list[dict[str, str]] | None = None,
    links: dict[str, str] | None = None,
    attachment_note: str | None = None,
    idempotency_key: str | None = None,
) -> tuple[bool, str | None]:
    """Send the bundle-ready email (§5.2). Returns ``(accepted, message_id)``.

    ``links`` are the signed document links the caller built (F6.4); when omitted
    the legacy results-page links are used. ``attachment_note`` is the one sentence
    describing what is attached / behind the links (F6.5). ``idempotency_key`` is
    forwarded to Resend so a safe retry of the same bundle never double-sends.
    """
    if not to_email:
        return False, None
    subject, html, text = report_bundle_email(
        tier=tier,
        client=client,
        domain=domain,
        counts=counts,
        links=links if links is not None else _bundle_links(scan_id=scan_id, report_id=report_id),
        attachment_note=attachment_note,
    )
    return await _post_email(
        to_email,
        subject,
        html,
        text=text,
        attachments=attachments,
        idempotency_key=idempotency_key,
    )


async def notify_quota_low(*, to_email: str | None, target: str, remaining: int) -> bool:
    """Send the 'quota running low' email (fire-and-forget)."""
    if not to_email:
        return False
    subject, html, text = quota_low_email(target, remaining, _buy_url())
    return await send_email(to_email, subject, html, text=text)


async def notify_purchase(
    *, to_email: str | None, target: str, credits: int, receipt_url: str | None = None
) -> bool:
    """Send the 'purchase confirmation' email (fire-and-forget)."""
    if not to_email:
        return False
    subject, html, text = purchase_confirmation_email(target, credits, receipt_url)
    return await send_email(to_email, subject, html, text=text)


__all__ = [
    "notify_purchase",
    "notify_quota_low",
    "notify_report_bundle_ready",
    "notify_report_ready",
    "send_email",
]
