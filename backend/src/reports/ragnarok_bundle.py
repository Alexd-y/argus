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
