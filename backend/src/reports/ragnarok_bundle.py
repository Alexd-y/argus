"""Shared in-memory renderer for the nine-file Ragnarøk bundle (§1 deliverable
matrix): 3 PDF + 3 HTML (Fix Actions / Executive Summary / Full Report) + JSON +
Markdown + CSV. Used by the customer ``bundle.zip`` download (``routers/reports``)
and the bundle-completion email (``report_pipeline``) so both deliver an identical
set from one code path.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from src.reports.bundle_enqueue import REPORT_DOCUMENTS
from src.reports.renderers.ragnarok_csv import render_findings_csv
from src.reports.renderers.ragnarok_html import render_document_html, render_document_pdf
from src.reports.renderers.ragnarok_json import render_ragnarok_json_str
from src.reports.renderers.ragnarok_md import render_markdown

logger = logging.getLogger(__name__)


def slugify(value: str, default: str = "report") -> str:
    """Filesystem-safe slug for the bundle filenames (§1 naming)."""
    out = re.sub(r"[^A-Za-z0-9._-]+", "-", str(value or "").strip()).strip("-.")
    return out or default


#: Canonical ``kind`` → filename suffix map (§1 / F1.4). Accepts the document
#: names (underscored) and the machine-export / archive kinds.
_KIND_SUFFIX = {
    "fix_actions": "fix-actions",
    "executive_summary": "executive-summary",
    "full_report": "full-report",
    "report": "report",
    "findings": "findings",
    "data": "data",
    "bundle": "bundle",
}


def _stem_date(ctx: dict[str, Any]) -> str:
    """``YYYY-MM-DD`` for the filename stem, from the scan completion time.

    Falls back to a slug of whatever date-ish value the context carries (never
    the report-row creation time if ``completedAt`` is present)."""
    raw = ctx.get("completedAt") or ctx.get("date") or ctx.get("reportDate")
    if raw:
        try:
            from datetime import datetime

            return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).strftime("%Y-%m-%d")
        except ValueError:
            return slugify(str(raw), "date")
    return "undated"


def bundle_stem(ctx: dict[str, Any]) -> str:
    """``{ClientName}_{domain}_{YYYY-MM-DD}`` stem shared by every channel (F1.4)."""
    client = slugify(ctx.get("clientName") or ctx.get("domain") or "client", "client")
    domain = slugify(ctx.get("domain") or "domain", "domain")
    return f"{client}_{domain}_{_stem_date(ctx)}"


def bundle_filename(ctx: dict[str, Any], kind: str, ext: str) -> str:
    """One filename for a document/export/archive ``kind`` (F1.4).

    Used for the stored object name, every ``Content-Disposition``, the ZIP
    entries and the email attachments, so all channels agree.
    """
    suffix = _KIND_SUFFIX.get(str(kind).replace("-", "_"), slugify(str(kind), "report"))
    return f"{bundle_stem(ctx)}_{suffix}.{str(ext).lstrip('.')}"


def render_ragnarok_bundle(
    projected: Any,
    *,
    tier: str,
    domain: str,
    date: str,
    context: dict[str, Any],
) -> dict[str, bytes]:
    """Render the full nine-file Ragnarøk bundle in memory.

    Returns ``{filename: bytes}``. A PDF that cannot be produced (no Chromium
    render backend) is logged and omitted rather than aborting the bundle — the
    HTML of that document is always present as the offline-capable equivalent.
    """
    # Prefer the single F1.4 stem derived from the shared context (clientName +
    # bare domain + scan-completion date); fall back to the positional
    # domain/date only for a context that predates build_ragnarok_context.
    if context.get("clientName") or context.get("completedAt"):
        stem = bundle_stem(context)
    else:
        client_slug = slugify(context.get("clientName") or domain, "client")
        stem = f"{client_slug}_{slugify(domain, 'domain')}_{slugify(date, 'date')}"
    files: dict[str, bytes] = {}
    for doc in REPORT_DOCUMENTS:
        files[f"{stem}_{doc.replace('_', '-')}.html"] = render_document_html(
            projected, tier=tier, document=doc, context=context
        ).encode("utf-8")
        try:
            files[f"{stem}_{doc.replace('_', '-')}.pdf"] = render_document_pdf(
                projected, tier=tier, document=doc, context=context
            )
        except RuntimeError:
            logger.warning(
                "report_pdf_backend_fallback",
                extra={"event": "report_pdf_backend_fallback", "tier": tier, "document": doc},
            )
    files[f"{stem}_report.json"] = render_ragnarok_json_str(
        projected, tier=tier, context=context
    ).encode("utf-8")
    files[f"{stem}_report.md"] = render_markdown(projected, tier=tier, context=context).encode("utf-8")
    files[f"{stem}_findings.csv"] = render_findings_csv(projected, tier=tier, context=context).encode("utf-8")
    return files
