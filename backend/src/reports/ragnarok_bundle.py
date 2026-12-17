"""Shared in-memory renderer for the nine-file Ragnarøk bundle (§1 deliverable
matrix): 3 PDF + 3 HTML (Fix Actions / Executive Summary / Full Report) + JSON +
Markdown + CSV. Used by the customer ``bundle.zip`` download (``routers/reports``)
and the bundle-completion email (``report_pipeline``) so both deliver an identical
set from one code path.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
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


#: Fixed, client-neutral in-storage filename per ``(format, document)`` for the
#: object key (F1.2). The stored key uses these stable names under a
#: ``{report_id}/`` sub-path; the client-named F1.4 filename (``bundle_filename``)
#: is applied only at download time via ``Content-Disposition``/ZIP/email.
def report_object_filename(fmt: str, document: str | None) -> str:
    f = str(fmt or "").lower()
    doc = str(document or "full_report").replace("-", "_").lower()
    if f in ("pdf", "html"):
        return f"{_KIND_SUFFIX.get(doc, 'full-report')}.{f}"
    if f == "json":
        return "report.json"
    if f == "md":
        return "report.md"
    if f == "csv":
        return "findings.csv"
    if f == "xml":
        return "report.xml"
    from src.reports.report_bundle import extension_for_logical_format

    return f"report.{extension_for_logical_format(f)}"


def _pdf_page_count(data: bytes) -> int | None:
    """Best-effort page count via pypdf; ``None`` when unavailable."""
    try:
        import io

        from pypdf import PdfReader

        return len(PdfReader(io.BytesIO(data)).pages)
    except Exception:  # noqa: BLE001 — page count is metadata, never fatal
        return None


@dataclass(frozen=True)
class BundleObject:
    """One rendered bundle file, tagged with its storage identity (F1.2)."""

    document: str  # fix_actions | executive_summary | full_report
    format: str  # pdf | html | json | md | csv
    filename: str  # client-named F1.4 filename (Content-Disposition / ZIP / email)
    data: bytes
    pages: int | None = None


def _bundle_stem_for(context: dict[str, Any], domain: str, date: str) -> str:
    # Prefer the single F1.4 stem derived from the shared context (clientName +
    # bare domain + scan-completion date); fall back to the positional
    # domain/date only for a context that predates build_ragnarok_context.
    if context.get("clientName") or context.get("completedAt"):
        return bundle_stem(context)
    client_slug = slugify(context.get("clientName") or domain, "client")
    return f"{client_slug}_{slugify(domain, 'domain')}_{slugify(date, 'date')}"


def render_ragnarok_bundle_objects(
    projected: Any,
    *,
    tier: str,
    context: dict[str, Any],
    domain: str = "",
    date: str = "",
) -> list[BundleObject]:
    """Render the nine bundle files once, as structured, storage-tagged objects.

    This is the single render path used to persist the customer bundle (F1.2):
    each object carries its ``(document, format)`` identity so the pipeline can
    store it under a unique object key and ``ReportObject`` row, plus the
    client-named F1.4 filename for later ``Content-Disposition``/ZIP/email.

    A PDF the backend cannot produce is logged and omitted here; the persistence
    layer's nine-pair completeness check (F1.2 ``expected_keys``) turns a missing
    document into a failed report (fail-closed), while the HTML twin is always
    present.
    """
    stem = _bundle_stem_for(context, domain, date)
    objects: list[BundleObject] = []
    for doc in REPORT_DOCUMENTS:
        slug = doc.replace("_", "-")
        html = render_document_html(projected, tier=tier, document=doc, context=context).encode(
            "utf-8"
        )
        objects.append(BundleObject(doc, "html", f"{stem}_{slug}.html", html))
        try:
            pdf = render_document_pdf(projected, tier=tier, document=doc, context=context)
        except RuntimeError:
            # EXP-PDF-06 / FA-15 — a PDF that could not be produced is MISSING, not a
            # fallback (the real engine→engine fallback is logged inside
            # render_document_pdf). Record it as a distinct event; the F6 release gate
            # turns the missing PDF into a failed report (fail-closed), so the bundle
            # never silently ships fewer than nine files.
            logger.warning(
                "report_pdf_missing",
                extra={"event": "report_pdf_missing", "tier": tier, "document": doc},
            )
        else:
            objects.append(
                BundleObject(doc, "pdf", f"{stem}_{slug}.pdf", pdf, _pdf_page_count(pdf))
            )
    objects.append(
        BundleObject(
            "full_report",
            "json",
            f"{stem}_report.json",
            render_ragnarok_json_str(projected, tier=tier, context=context).encode("utf-8"),
        )
    )
    objects.append(
        BundleObject(
            "full_report",
            "md",
            f"{stem}_report.md",
            render_markdown(projected, tier=tier, context=context).encode("utf-8"),
        )
    )
    objects.append(
        BundleObject(
            "full_report",
            "csv",
            f"{stem}_findings.csv",
            render_findings_csv(projected, tier=tier, context=context).encode("utf-8"),
        )
    )
    return objects


def render_ragnarok_bundle(
    projected: Any,
    *,
    tier: str,
    domain: str,
    date: str,
    context: dict[str, Any],
) -> dict[str, bytes]:
    """Render the full nine-file Ragnarøk bundle in memory as ``{filename: bytes}``.

    Thin wrapper over :func:`render_ragnarok_bundle_objects` for the ZIP download
    and email-attachment paths that key by the client-facing filename.
    """
    objects = render_ragnarok_bundle_objects(
        projected, tier=tier, context=context, domain=domain, date=date
    )
    return {obj.filename: obj.data for obj in objects}
