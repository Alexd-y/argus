"""Transactional email templates for customer notifications (Block 4.7).

Pure functions returning ``(subject, html, text)`` for Resend delivery. All
user-controlled values (target, addresses) are HTML-escaped to prevent
injection into the email body. No secrets or credentials are ever included.
"""

from __future__ import annotations

from html import escape

#: F6.5 / EXP-EMAIL-12 — the brand string comes from settings (defaults
#: ``Ragnarøk`` / ``Svalbard Security`` with the ``ø``), never a hard-coded literal
#: (rule 6). Resolved lazily so a test or operator override is honoured.
_FONT_STACK = "Inter, -apple-system, 'Segoe UI', Arial, sans-serif"


def _brand() -> str:
    from src.core.config import settings

    product = (getattr(settings, "report_brand_product", "") or "Ragnarøk").strip()
    company = (getattr(settings, "report_brand_company", "") or "Svalbard Security").strip()
    return f"{product} by {company}"


def _footer_html() -> str:
    return (
        '<hr style="border:none;border-top:1px solid #eee;margin:24px 0">'
        '<p style="color:#888;font-size:12px">'
        f"{escape(_brand())} — authorized testing only. "
        "You received this because a scan was requested for your address."
        "</p>"
    )


def _wrap(title: str, body_html: str) -> str:
    return (
        f'<div style="font-family:{_FONT_STACK};max-width:560px;'
        'margin:0 auto;color:#1a1a1a">'
        f'<h2 style="color:#6d28d9;margin:0 0 16px">{escape(title)}</h2>'
        f"{body_html}"
        f"{_footer_html()}"
        "</div>"
    )


def report_ready_email(
    target: str,
    scan_id: str,  # noqa: ARG001 - retained for signature/API compatibility
    view_url: str,
) -> tuple[str, str, str]:
    """Email sent when a scan report is ready to view."""
    safe_target = escape(target)
    safe_url = escape(view_url, quote=True)
    subject = f"Your security report for {target} is ready"
    html = _wrap(
        "Your report is ready",
        f"<p>The security assessment for <strong>{safe_target}</strong> has finished "
        "and your report is ready to view.</p>"
        f'<p style="margin:24px 0">'
        f'<a href="{safe_url}" style="background:#6d28d9;color:#fff;text-decoration:none;'
        'padding:10px 18px;border-radius:6px;display:inline-block">View report</a></p>'
        f'<p style="color:#888;font-size:12px">Or open: {safe_url}</p>',
    )
    text = f"Your security report for {target} is ready.\nView it here: {view_url}\n"
    return subject, html, text


_TIER_NAME = {"midgard": "Overview", "asgard": "Continuous", "valhalla": "Full Surface"}


def report_bundle_email(
    *,
    tier: str,
    client: str,
    domain: str,
    counts: dict[str, int],
    links: dict[str, str],
    attachment_note: str | None = None,
) -> tuple[str, str, str]:
    """Email sent once a report BUNDLE is fully rendered and gates passed (§5.2).

    ``domain`` is the bare hostname (F6.5 / EXP-EMAIL-12) and ``client`` the real
    client name; the body shows 'prepared for {client}' when it differs from the
    domain. ``links`` maps a label to a signed/absolute URL (the three documents
    and the results page); only http(s) links are rendered (defense-in-depth).
    ``attachment_note`` is the one sentence saying what is attached (3 PDFs + data
    ZIP) or, when attachments were dropped, that the files are behind the links. No
    findings text is ever put in the subject.
    """
    tier_name = _TIER_NAME.get((tier or "").lower(), (tier or "report").title())
    safe_domain = escape(domain)
    subject = f"Your {tier_name} security report for {domain} is ready"

    def _sev(n: int, label: str, color: str) -> str:
        return (
            f'<span style="display:inline-block;margin:0 10px 6px 0;color:{color};'
            f'font-weight:600">{int(n or 0)} {escape(label)}</span>'
        )

    counts_html = (
        _sev(counts.get("critical", 0), "Critical", "#dc2626")
        + _sev(counts.get("high", 0), "High", "#ea580c")
        + _sev(counts.get("medium", 0), "Medium", "#d97706")
        + _sev(counts.get("low", 0), "Low", "#2563eb")
        + _sev(counts.get("info", 0), "Info", "#64748b")
    )
    btns = []
    for label, url in (links or {}).items():
        if not isinstance(url, str) or not url.startswith(("https://", "http://")):
            continue
        btns.append(
            f'<a href="{escape(url, quote=True)}" style="background:#6d28d9;color:#fff;'
            "text-decoration:none;padding:9px 16px;border-radius:6px;display:inline-block;"
            f'margin:0 8px 8px 0">{escape(label)}</a>'
        )
    prepared = (
        f" prepared for <strong>{escape(client)}</strong>" if client and client != domain else ""
    )
    note_html = (
        f'<p style="margin:14px 0;color:#444;font-size:14px">{escape(attachment_note)}</p>'
        if attachment_note
        else ""
    )
    html = _wrap(
        f"Your {tier_name} report is ready",
        f"<p>The <strong>{escape(tier_name)}</strong> security assessment for "
        f"<strong>{safe_domain}</strong>{prepared} has finished.</p>"
        f'<p style="margin:14px 0">{counts_html}</p>'
        f"{note_html}"
        f'<p style="margin:20px 0">{"".join(btns)}</p>',
    )
    lines = [f"Your {tier_name} security report for {domain} is ready."]
    if client and client != domain:
        lines.append(f"Prepared for {client}.")
    if attachment_note:
        lines.append(attachment_note)
    for label, url in (links or {}).items():
        if isinstance(url, str) and url.startswith(("https://", "http://")):
            lines.append(f"{label}: {url}")
    text = "\n".join(lines) + "\n"
    return subject, html, text


def quota_low_email(target: str, remaining: int, buy_url: str) -> tuple[str, str, str]:
    """Email sent when a subscriber's scan quota is running low."""
    safe_target = escape(target)
    safe_url = escape(buy_url, quote=True)
    subject = f"You have {remaining} scan(s) left"
    html = _wrap(
        "Your scan quota is running low",
        f"<p>You have <strong>{remaining}</strong> scan(s) remaining for "
        f"<strong>{safe_target}</strong> this period.</p>"
        f'<p style="margin:24px 0">'
        f'<a href="{safe_url}" style="background:#6d28d9;color:#fff;text-decoration:none;'
        'padding:10px 18px;border-radius:6px;display:inline-block">Buy more scans</a></p>',
    )
    text = f"You have {remaining} scan(s) left for {target}. Buy more: {buy_url}\n"
    return subject, html, text


def purchase_confirmation_email(
    target: str, credits: int, receipt_url: str | None = None
) -> tuple[str, str, str]:
    """Email confirming a scan-credit purchase."""
    safe_target = escape(target)
    subject = f"Purchase confirmed — {credits} scan credit(s)"
    # Only allow http(s) receipt links (defense-in-depth against javascript:/data:).
    receipt_html = (
        f'<p style="margin:24px 0"><a href="{escape(receipt_url, quote=True)}" '
        'style="color:#6d28d9">View receipt</a></p>'
        if receipt_url and receipt_url.startswith(("https://", "http://"))
        else ""
    )
    html = _wrap(
        "Purchase confirmed",
        f"<p>Thank you — <strong>{credits}</strong> scan credit(s) have been added for "
        f"<strong>{safe_target}</strong>.</p>{receipt_html}",
    )
    text = f"Purchase confirmed: {credits} scan credit(s) added for {target}.\n"
    return subject, html, text


__all__ = [
    "purchase_confirmation_email",
    "quota_low_email",
    "report_bundle_email",
    "report_ready_email",
]
