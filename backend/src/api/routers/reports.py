"""Reports router — GET /reports, GET /reports/:id, GET /reports/:id/download."""

from __future__ import annotations

import contextlib
import io
import logging
from typing import Any
from urllib.parse import quote, urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import RedirectResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, StrictStr
from sqlalchemy import String, cast, select

from src.api.schemas import (
    ErrorResponse,
    Finding,
    ReportDetailResponse,
    ReportListResponse,
    ReportSummary,
)
from src.core.tenant import get_current_tenant_id
from src.db.models import Finding as FindingModel
from src.db.models import Report, ReportObject
from src.db.session import async_session_factory, set_session_tenant
from src.owasp_top10_2025 import parse_owasp_category
from src.reports.bundle_enqueue import (
    REPORT_DOCUMENTS,
    assert_report_tier_entitled,
)
from src.reports.finding_metadata import (
    normalize_confidence,
    normalize_evidence_refs,
    normalize_evidence_type,
)
from src.reports.generators import (
    VALHALLA_SECTIONS_CSV_FORMAT,
    generate_csv,
    generate_html,
    generate_json,
    generate_markdown,
    generate_pdf,
    generate_valhalla_sections_csv,
    generate_xml,
)
from src.reports.ragnarok_bundle import bundle_filename as _bundle_filename
from src.reports.ragnarok_bundle import render_ragnarok_bundle as _render_ragnarok_bundle
from src.reports.ragnarok_context import build_ragnarok_context
from src.reports.renderers.ragnarok_csv import render_findings_csv as _ragnarok_csv
from src.reports.renderers.ragnarok_html import render_document_html as _ragnarok_html
from src.reports.renderers.ragnarok_html import render_document_pdf as _ragnarok_pdf
from src.reports.renderers.ragnarok_json import render_ragnarok_json_str as _ragnarok_json
from src.reports.renderers.ragnarok_md import render_markdown as _ragnarok_md
from src.reports.report_bundle import (
    ReportBundle,
    ReportFormat,
    ReportTier,
    extension_for_logical_format,
)
from src.reports.report_bundle import ReportTier as _ReportTier
from src.reports.report_findings_scope import (
    load_findings_for_report,
    scan_id_hint_for_report_findings,
)
from src.reports.report_pipeline import (
    _upsert_report_object,
    resolve_scan_id_for_report,
)
from src.reports.report_service import (
    ReportGenerationError,
    ReportNotFoundError,
    ReportService,
)
from src.reports.storage import download as storage_download
from src.reports.storage import exists as storage_exists
from src.reports.storage import get_presigned_url
from src.reports.tenant_pdf_format import resolve_tenant_pdf_archival_format
from src.reports.tier_classifier import classify_for_tier as _classify_for_tier
from src.services.reporting import build_report_export_payload
from src.storage.s3 import (
    download_by_key,
    get_presigned_url_by_key,
    upload_report_artifact,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/reports", tags=["reports"])

# OpenAPI: ошибки для путей под contract_http_exception_handler — JSON { error, code?, details? }
_REPORT_HTTP_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorResponse, "description": "Bad request"},
    404: {"model": ErrorResponse, "description": "Not found"},
    422: {"model": ErrorResponse, "description": "Validation failed"},
    503: {"model": ErrorResponse, "description": "Service unavailable"},
}


def _hostname_from_target_string(value: str) -> str | None:
    """Parse hostname from a full URL or a bare host (for list filter fallback)."""
    raw = (value or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = f"https://{raw}"
    try:
        host = urlparse(raw).hostname
        return host.lower() if host else None
    except Exception:
        return None


# Valhalla mandatory LLM remediation/closure deliverable artifacts + manifest
# (emitted by the report pipeline when valhalla_llm_remediation_enabled).
_VALHALLA_LLM_FORMATS: dict[str, str] = {
    "valhalla_llm_json": "application/json; charset=utf-8",
    "valhalla_llm_md": "text/markdown; charset=utf-8",
    "valhalla_llm_xml": "application/xml; charset=utf-8",
    "valhalla_llm_html": "text/html; charset=utf-8",
    "valhalla_llm_pdf": "application/pdf",
    "valhalla_llm_manifest": "application/json; charset=utf-8",
    "valhalla_verification_kit": "application/zip",
}

VALID_FORMATS = {
    "pdf",
    "html",
    "json",
    "csv",
    "md",
    "xml",
    VALHALLA_SECTIONS_CSV_FORMAT,
    *_VALHALLA_LLM_FORMATS,
}

# F0.2 / REAL-PIPE-09 — the CUSTOMER download router serves only the Ragnarøk suite
# (§1). Internal operator artifacts (valhalla_sections.csv, valhalla_llm_*,
# verification_kit) are admin-only; ``xml`` is on demand for Full Surface only
# (enforced after the tier gate). The legacy ``schema=argus-legacy`` bypass is gone.
_CUSTOMER_DOWNLOAD_FORMATS: frozenset[str] = frozenset({"pdf", "html", "json", "md", "csv", "xml"})
CONTENT_TYPES = {
    "pdf": "application/pdf",
    "html": "text/html; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
    "xml": "application/xml; charset=utf-8",
    VALHALLA_SECTIONS_CSV_FORMAT: "text/csv; charset=utf-8",
    **_VALHALLA_LLM_FORMATS,
}


def _serialize_requested_formats(raw: Any) -> list[str] | None:
    """Normalize Report.requested_formats JSONB (list or {formats: [...]}) for API responses."""
    if raw is None:
        return None
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, dict):
        inner = raw.get("formats")
        if isinstance(inner, list):
            return [str(x) for x in inner]
    return None


def _attachment_content_disposition(filename: str) -> str:
    """
    RFC 6266 attachment header: ASCII fallback + RFC 5987 filename* for UTF-8 (RPT-009).
    """
    safe_ascii = filename.encode("ascii", "replace").decode("ascii").replace('"', "_")
    encoded = quote(filename, safe="")
    return f"attachment; filename=\"{safe_ascii}\"; filename*=UTF-8''{encoded}"


def _bundle_object_media(fmt: str) -> str:
    """Media type for a stored Ragnarøk bundle object, matching the on-demand render."""
    return {
        "pdf": "application/pdf",
        "html": "text/html; charset=utf-8",
        "json": "application/json",
        "md": "text/markdown; charset=utf-8",
        "csv": "text/csv; charset=utf-8",
    }.get(fmt, CONTENT_TYPES.get(fmt, "application/octet-stream"))


def _bundle_object_name(ctx: dict, fmt: str, document: str) -> str:
    """F1.4 client-facing filename for a (format, document) bundle object."""
    if fmt in ("pdf", "html"):
        return _bundle_filename(ctx, document, fmt)
    if fmt == "csv":
        return _bundle_filename(ctx, "findings", "csv")
    return _bundle_filename(ctx, "report", fmt)  # json, md


async def _serve_stored_bundle_object(
    session,
    *,
    report,
    report_id: str,
    tenant_id: str,
    fmt: str,
    document: str,
    tier_str: str,
    scan_id: str | None,
    redirect: bool,
):
    """Serve the stored ``(format, document)`` ``ReportObject`` bytes rendered once
    at pipeline time (F1.3 / rule 2). Returns a response, or ``None`` to fall back
    to an on-demand render when nothing is stored for this scan (old scans).

    Best-effort: any lookup/storage error returns ``None`` so the caller renders
    on demand (F6 will make the stored bytes authoritative and fail-closed)."""
    try:
        ro = (
            await session.execute(
                select(ReportObject)
                .where(
                    cast(ReportObject.report_id, String) == report_id,
                    ReportObject.format == fmt,
                    ReportObject.document == document,
                    cast(ReportObject.tenant_id, String) == tenant_id,
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if ro is None or not getattr(ro, "object_key", None):
            return None
        # Lightweight context (no render) just for the F1.4 Content-Disposition name.
        ctx = await build_ragnarok_context(session, report=report, tier=tier_str, scan_id=scan_id)
        disp = _bundle_object_name(ctx, fmt, document)
        if redirect:
            # Short TTL: the client follows this 302 immediately. The long-lived
            # (7-day) presigned links belong to the email delivery path (F6.4),
            # not an interactive download redirect.
            url = get_presigned_url_by_key(ro.object_key, expires_in=300)
            if url:
                return RedirectResponse(url=url, status_code=302)
        data = download_by_key(ro.object_key)
        if data is None:
            return None
        return StreamingResponse(
            io.BytesIO(data),
            media_type=_bundle_object_media(fmt),
            headers={"Content-Disposition": _attachment_content_disposition(disp)},
        )
    except Exception:  # noqa: BLE001 — stored-serve is an optimization; render on error
        logger.warning(
            "ragnarok_stored_serve_failed",
            extra={"report_id": report_id, "format": fmt, "document": document},
        )
        return None


def _report_to_summary(report: Report) -> ReportSummary:
    """Build ReportSummary from Report.summary JSONB."""
    s = dict(report.summary or {})
    s.pop("ai_insights", None)
    return ReportSummary(
        critical=int(s.get("critical", 0)),
        high=int(s.get("high", 0)),
        medium=int(s.get("medium", 0)),
        low=int(s.get("low", 0)),
        info=int(s.get("info", 0)),
        technologies=s.get("technologies", []) or [],
        sslIssues=int(s.get("sslIssues", 0)),
        headerIssues=int(s.get("headerIssues", 0)),
        leaksFound=bool(s.get("leaksFound", False)),
    )


def _get_ai_insights(report: Report) -> list[str]:
    """Extract ai_insights from Report.summary JSONB."""
    s = report.summary or {}
    ai = s.get("ai_insights")
    if isinstance(ai, list):
        return [str(x) for x in ai]
    if ai:
        return [str(ai)]
    return []


def _findings_to_schema(findings: list[FindingModel]) -> list[Finding]:
    """Convert DB findings to API schema."""
    return [
        Finding(
            severity=f.severity,
            title=f.title,
            description=f.description or "",
            cwe=f.cwe,
            cvss=f.cvss,
            owasp_category=parse_owasp_category(f.owasp_category),
            proof_of_concept=f.proof_of_concept if isinstance(f.proof_of_concept, dict) else None,
            confidence=normalize_confidence(getattr(f, "confidence", None), default="likely"),
            evidence_type=normalize_evidence_type(getattr(f, "evidence_type", None)),
            evidence_refs=normalize_evidence_refs(getattr(f, "evidence_refs", None)),
            reproducible_steps=getattr(f, "reproducible_steps", None),
            applicability_notes=getattr(f, "applicability_notes", None),
            compliance=f.compliance if isinstance(getattr(f, "compliance", None), list) else None,
        )
        for f in findings
    ]


@router.get(
    "",
    response_model=list[ReportListResponse],
    responses={
        **_REPORT_HTTP_ERROR_RESPONSES,
    },
)
async def list_reports(
    target: str | None = Query(None, description="Filter by target URL"),
    scan_id: str | None = Query(
        None, description="Filter by scan id (F1.5 — resolve a scan's report)"
    ),
    tenant_id: str = Depends(get_current_tenant_id),
) -> list[ReportListResponse]:
    """List reports. Filtered by tenant (IDOR-safe). Optional filter by target or scan.

    The finalize "anchor" row (``report_metadata.role == 'anchor'``) is never a
    customer deliverable and is excluded (F1.5) — so the newest listed row for a
    scan/target is the generate-all bundle row.
    """
    async with async_session_factory() as session:
        await set_session_tenant(session, tenant_id)
        q = (
            select(Report)
            .where(cast(Report.tenant_id, String) == tenant_id)
            .order_by(Report.created_at.desc())
        )
        if scan_id:
            q = q.where(cast(Report.scan_id, String) == scan_id)
        if target:
            q = q.where(Report.target == target)
        result = await session.execute(q)
        reports = [
            r for r in result.scalars().all() if (r.report_metadata or {}).get("role") != "anchor"
        ]

        # Frontend historically passed host-only (?target=example.com) while Report.target is full URL.
        if target and not reports:
            want_host = _hostname_from_target_string(target)
            if want_host:
                q2 = (
                    select(Report)
                    .where(cast(Report.tenant_id, String) == tenant_id)
                    .order_by(Report.created_at.desc())
                )
                result2 = await session.execute(q2)
                reports = [
                    r
                    for r in result2.scalars().all()
                    if _hostname_from_target_string(r.target or "") == want_host
                    and (r.report_metadata or {}).get("role") != "anchor"
                ]

        if not reports:
            return []

        out = []
        for report in reports:
            scan_for = await scan_id_hint_for_report_findings(
                session,
                tenant_id=tenant_id,
                report_id=report.id,
                report_scan_id=report.scan_id,
            )
            findings = await load_findings_for_report(
                session,
                tenant_id=tenant_id,
                report_id=report.id,
                scan_id=scan_for,
            )
            summary = _report_to_summary(report)
            out.append(
                ReportListResponse(
                    report_id=report.id,
                    target=report.target,
                    summary=summary,
                    findings=_findings_to_schema(findings),
                    technologies=report.technologies or [],
                    generation_status=report.generation_status or "ready",
                    tier=report.tier or "midgard",
                    requested_formats=_serialize_requested_formats(report.requested_formats),
                    baseline=(report.summary or {}).get("baseline"),
                    wstg=(report.summary or {}).get("wstg"),
                )
            )
        return out


@router.get(
    "/{report_id}",
    response_model=ReportDetailResponse,
    responses={
        404: _REPORT_HTTP_ERROR_RESPONSES[404],
        422: _REPORT_HTTP_ERROR_RESPONSES[422],
    },
)
async def get_report(
    report_id: str,
    tenant_id: str = Depends(get_current_tenant_id),
) -> ReportDetailResponse:
    """Get full report by ID. Filtered by tenant (IDOR-safe)."""
    async with async_session_factory() as session:
        await set_session_tenant(session, tenant_id)
        result = await session.execute(
            select(Report).where(
                cast(Report.id, String) == report_id,
                cast(Report.tenant_id, String) == tenant_id,
            )
        )
        report = result.scalar_one_or_none()
        if not report:
            raise HTTPException(status_code=404, detail="Report not found")

        scan_for = await scan_id_hint_for_report_findings(
            session,
            tenant_id=tenant_id,
            report_id=report_id,
            report_scan_id=report.scan_id,
        )
        findings = await load_findings_for_report(
            session,
            tenant_id=tenant_id,
            report_id=report_id,
            scan_id=scan_for,
        )

        return ReportDetailResponse(
            report_id=report.id,
            target=report.target,
            summary=_report_to_summary(report),
            findings=_findings_to_schema(findings),
            technologies=report.technologies or [],
            created_at=report.created_at.isoformat() if report.created_at else None,
            scan_id=report.scan_id,
            generation_status=report.generation_status or "ready",
            tier=report.tier or "midgard",
            requested_formats=_serialize_requested_formats(report.requested_formats),
            baseline=(report.summary or {}).get("baseline"),
            wstg=(report.summary or {}).get("wstg"),
        )


@router.get(
    "/{report_id}/download",
    response_model=None,
    responses={
        400: _REPORT_HTTP_ERROR_RESPONSES[400],
        404: _REPORT_HTTP_ERROR_RESPONSES[404],
        503: _REPORT_HTTP_ERROR_RESPONSES[503],
    },
)
async def download_report(
    report_id: str,
    format: str = Query(
        "pdf",
        description="pdf|html|json|csv|valhalla_sections.csv (Valhalla tier only)",
    ),
    regenerate: bool = Query(False, description="Force regeneration, skip cache"),
    redirect: bool = Query(False, description="Redirect to presigned URL instead of streaming"),
    document: str | None = Query(
        None,
        description="fix_actions|executive_summary|full_report — required for pdf/html",
    ),
    schema: str = Query(  # noqa: ARG001 — kept for backward-compat; the customer router ignores it
        "ragnarok",
        description="Deprecated/ignored — the customer router always serves the Ragnarøk suite (schema 2.1.0).",
    ),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Download report in specified format. Filtered by tenant (IDOR-safe)."""
    fmt = format.lower()
    # F0.2 / REAL-PIPE-09 — reject internal operator formats on the customer router
    # (valhalla_sections.csv, valhalla_llm_*, verification_kit). Those are admin-only.
    if fmt not in _CUSTOMER_DOWNLOAD_FORMATS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid format. Use: {', '.join(sorted(_CUSTOMER_DOWNLOAD_FORMATS))}",
        )

    async with async_session_factory() as session:
        await set_session_tenant(session, tenant_id)
        result = await session.execute(
            select(Report).where(
                cast(Report.id, String) == report_id,
                cast(Report.tenant_id, String) == tenant_id,
            )
        )
        report = result.scalar_one_or_none()
        if not report:
            raise HTTPException(status_code=404, detail="Report not found")

        t_id = str(report.tenant_id or "default")
        effective_scan_id = await resolve_scan_id_for_report(
            session, tenant_id, report_id, report, scan_id_hint=None
        )
        filename = f"report.{fmt}"

        # Customer tier gate applies to EVERY download path — legacy cache, xml,
        # valhalla_sections, presigned redirect and the Ragnarøk suite alike — so a
        # customer can never reach another tier's report by switching schema/format
        # (authz / IDOR, acceptance #6). Admin downloads use a separate router.
        tier_str = await _tier_gate_or_403(
            session, tenant_id=tenant_id, scan_id=effective_scan_id, report=report
        )

        # --- Ragnarøk suite (§5.1): on-demand render of the scan's own tier --------
        # F0.2 / REAL-PIPE-09: the legacy ``schema=argus-legacy`` bypass is removed —
        # the five core formats ALWAYS render through the Ragnarøk renderers.
        _RAGNAROK_FMTS = {"pdf", "html", "json", "md", "csv"}
        if fmt == "xml" and tier_str != "valhalla":
            # xml is on demand for Full Surface only (§1).
            raise HTTPException(
                status_code=400,
                detail="xml export is only available for Full Surface reports.",
            )
        if fmt in _RAGNAROK_FMTS:
            if fmt in ("pdf", "html"):
                doc = (document or "").strip().lower()
                if doc not in REPORT_DOCUMENTS:
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            "document is required for pdf/html: "
                            "fix_actions|executive_summary|full_report"
                        ),
                    )
            else:
                doc = "full_report"
            if not effective_scan_id:
                raise HTTPException(
                    status_code=400,
                    detail="Report export is unavailable: no scan linked to this report.",
                )
            # F1.3 (rule 2) — serve the bytes rendered once by the pipeline; only
            # fall back to an on-demand render when nothing is stored for this scan
            # (scans predating the store, or an explicit ?regenerate=true).
            if not regenerate:
                stored = await _serve_stored_bundle_object(
                    session,
                    report=report,
                    report_id=report_id,
                    tenant_id=str(tenant_id),
                    fmt=fmt,
                    document=doc,
                    tier_str=tier_str,
                    scan_id=effective_scan_id,
                    redirect=redirect,
                )
                if stored is not None:
                    return stored
            try:
                rd, jctx = await build_report_export_payload(
                    session,
                    tenant_id=tenant_id,
                    report_id=report_id,
                    scan_id=effective_scan_id,
                    tier=tier_str,
                    include_minio=True,
                    sync_ai=False,
                )
                projected = _classify_for_tier(rd, _ReportTier(tier_str))
                # F1.1 — one context builder (client name, dates, hosts, brand,
                # filenames) instead of the old ``{"domain": report.target}``.
                ctx = await build_ragnarok_context(
                    session,
                    report=report,
                    report_data=rd,
                    template_context=jctx,
                    tier=tier_str,
                    scan_id=effective_scan_id,
                )
                if fmt == "html":
                    body, media = (
                        _ragnarok_html(projected, tier=tier_str, document=doc, context=ctx).encode(
                            "utf-8"
                        ),
                        "text/html; charset=utf-8",
                    )
                    disp = _bundle_filename(ctx, doc, "html")
                elif fmt == "pdf":
                    try:
                        body, media = (
                            _ragnarok_pdf(projected, tier=tier_str, document=doc, context=ctx),
                            "application/pdf",
                        )
                        disp = _bundle_filename(ctx, doc, "pdf")
                    except RuntimeError:
                        # F6.2 / REAL-PIPE-05 — a PDF request must NEVER return HTML with
                        # 200. When no engine can produce the PDF, fail closed with 503
                        # so the client retries / the operator fixes the backend instead
                        # of silently receiving a mislabelled .html document.
                        logger.warning(
                            "report_pdf_backend_unavailable",
                            extra={
                                "event": "report_pdf_backend_unavailable",
                                "tier": tier_str,
                                "document": doc,
                                "report_id": report_id,
                            },
                        )
                        raise HTTPException(
                            status_code=503, detail="pdf_backend_unavailable"
                        ) from None
                elif fmt == "json":
                    body, media = (
                        _ragnarok_json(projected, tier=tier_str, context=ctx).encode("utf-8"),
                        "application/json",
                    )
                    disp = _bundle_filename(ctx, "report", "json")
                elif fmt == "md":
                    body, media = (
                        _ragnarok_md(projected, tier=tier_str, context=ctx).encode("utf-8"),
                        "text/markdown; charset=utf-8",
                    )
                    disp = _bundle_filename(ctx, "report", "md")
                else:  # csv (string already carries the UTF-8 BOM)
                    body, media = (
                        _ragnarok_csv(projected, tier=tier_str, context=ctx).encode("utf-8"),
                        "text/csv; charset=utf-8",
                    )
                    disp = _bundle_filename(ctx, "findings", "csv")
            except HTTPException:
                raise
            except Exception:
                logger.exception("ragnarok_export_failed", extra={"report_id": report_id})
                raise HTTPException(
                    status_code=503, detail="Report export is temporarily unavailable."
                ) from None
            return StreamingResponse(
                io.BytesIO(body),
                media_type=media,
                headers={"Content-Disposition": _attachment_content_disposition(disp)},
            )

        use_cache = not regenerate
        if use_cache:
            # Only reached for the non-Ragnarøk exports (xml/sarif/junit); the five
            # core formats always return above. Those exports are single-document,
            # but pin document='full_report' so this stays a one-row lookup even if
            # a document-split variant is added later (the bundle can hold several
            # rows per (report_id, format), which would break scalar_one_or_none).
            ro_result = await session.execute(
                select(ReportObject)
                .where(
                    cast(ReportObject.report_id, String) == report_id,
                    ReportObject.format == fmt,
                    ReportObject.document == "full_report",
                    cast(ReportObject.tenant_id, String) == t_id,
                )
                .limit(1)
            )
            ro = ro_result.scalar_one_or_none()
            if ro and ro.object_key:
                if redirect:
                    presigned_url = get_presigned_url_by_key(ro.object_key)
                    if presigned_url:
                        return RedirectResponse(url=presigned_url, status_code=302)
                data = download_by_key(ro.object_key)
                if data:
                    fname = f"report-{report_id}.{extension_for_logical_format(fmt)}"
                    return StreamingResponse(
                        io.BytesIO(data),
                        media_type=CONTENT_TYPES[fmt],
                        headers={"Content-Disposition": _attachment_content_disposition(fname)},
                    )

            cached = (
                storage_exists(t_id, effective_scan_id, "reports", filename)
                if effective_scan_id
                else False
            )
            if cached:
                if redirect:
                    presigned_url = get_presigned_url(t_id, effective_scan_id, "reports", filename)
                    if presigned_url:
                        return RedirectResponse(url=presigned_url, status_code=302)
                data = storage_download(t_id, effective_scan_id, "reports", filename)
                if data:
                    fname = f"report-{report_id}.{extension_for_logical_format(fmt)}"
                    return StreamingResponse(
                        io.BytesIO(data),
                        media_type=CONTENT_TYPES[fmt],
                        headers={"Content-Disposition": _attachment_content_disposition(fname)},
                    )

        if not effective_scan_id:
            raise HTTPException(
                status_code=400,
                detail="Report export is unavailable: no scan linked to this report.",
            )

        tier_str = str(report.tier or "midgard")
        stored_key: str | None = None
        try:
            report_data, jctx = await build_report_export_payload(
                session,
                tenant_id=tenant_id,
                report_id=report_id,
                scan_id=effective_scan_id,
                tier=report.tier,
                include_minio=True,
                sync_ai=True,
            )
            if fmt == VALHALLA_SECTIONS_CSV_FORMAT:
                if tier_str != "valhalla":
                    raise HTTPException(
                        status_code=400,
                        detail="valhalla_sections.csv is only available for valhalla tier reports",
                    )
                content = generate_valhalla_sections_csv(report_data, jinja_context=jctx)
            elif fmt == "pdf":
                tenant_pdf_format = await resolve_tenant_pdf_archival_format(session, t_id)
                content = generate_pdf(
                    report_data,
                    jinja_context=jctx,
                    tier=tier_str,
                    pdf_archival_format=tenant_pdf_format,
                )
            elif fmt == "html":
                content = generate_html(report_data, jinja_context=jctx, tier=tier_str)
            elif fmt == "json":
                content = generate_json(report_data, jinja_context=jctx, tier=tier_str)
            elif fmt == "md":
                content = generate_markdown(report_data, jinja_context=jctx, tier=tier_str)
            elif fmt == "xml":
                # D5 fix: XML must be real XML, not CSV under an application/xml MIME.
                content = generate_xml(report_data, jinja_context=jctx, tier=tier_str)
            elif fmt == "csv":
                content = generate_csv(report_data, jinja_context=jctx, tier=tier_str)
            else:
                # No silent CSV substitution for unknown/unsupported formats.
                raise HTTPException(
                    status_code=400,
                    detail=f"Unsupported format: {fmt}",
                )

            try:
                stored_key = upload_report_artifact(
                    t_id,
                    effective_scan_id,
                    tier_str,
                    str(report.id),
                    fmt,
                    content,
                    content_type=CONTENT_TYPES[fmt],
                )
                if stored_key:
                    await _upsert_report_object(
                        session,
                        tenant_id=t_id,
                        scan_id=effective_scan_id,
                        report_id=str(report.id),
                        fmt=fmt,
                        object_key=stored_key,
                        size_bytes=len(content),
                    )
                    try:
                        await session.commit()
                    except Exception:
                        with contextlib.suppress(Exception):
                            await session.rollback()
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid report path") from None
        except HTTPException:
            raise
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid report path") from None
        except Exception:
            logger.exception(
                "report_download_export_failed",
                extra={"report_id": report_id, "tenant_id": tenant_id},
            )
            raise HTTPException(
                status_code=503,
                detail="Report export is temporarily unavailable.",
            ) from None

        if redirect and stored_key:
            presigned_url = get_presigned_url_by_key(stored_key)
            if presigned_url:
                return RedirectResponse(url=presigned_url, status_code=302)

    fname = f"report-{report_id}.{extension_for_logical_format(fmt)}"
    return StreamingResponse(
        io.BytesIO(content),
        media_type=CONTENT_TYPES[fmt],
        headers={"Content-Disposition": _attachment_content_disposition(fname)},
    )


async def _tier_gate_or_403(session, *, tenant_id: str, scan_id: str | None, report: Report) -> str:
    """Enforce the customer tier gate FAIL-CLOSED; return the (lowercased) tier.

    EXP-DL-08 — previously this skipped the check when the scan was missing or the
    scan row could not be resolved, so a report whose scan was deleted (``scan_id``
    set null) streamed ungated. Now a missing/unresolvable scan is a 403, and the
    tier must equal ``report_tier_for_scan(scan)`` (shared with the generate
    endpoints via ``assert_report_tier_entitled``).
    """
    tier_str = str(report.tier or "midgard").lower()
    return await assert_report_tier_entitled(
        session, tenant_id=tenant_id, scan_id=scan_id, tier=tier_str
    )


@router.get("/{report_id}/bundle.zip", response_model=None)
async def download_report_bundle(
    report_id: str,
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Download all nine Ragnarøk files for the scan's own tier as a single ZIP (§5.1)."""
    import zipfile

    async with async_session_factory() as session:
        await set_session_tenant(session, tenant_id)
        report = (
            await session.execute(
                select(Report).where(
                    cast(Report.id, String) == report_id,
                    cast(Report.tenant_id, String) == tenant_id,
                )
            )
        ).scalar_one_or_none()
        if not report:
            raise HTTPException(status_code=404, detail="Report not found")
        effective_scan_id = await resolve_scan_id_for_report(
            session, tenant_id, report_id, report, scan_id_hint=None
        )
        tier_str = await _tier_gate_or_403(
            session, tenant_id=tenant_id, scan_id=effective_scan_id, report=report
        )
        if not effective_scan_id:
            raise HTTPException(status_code=400, detail="No scan linked to this report.")
        _BUNDLE_FORMATS = ("pdf", "html", "json", "md", "csv")
        files: dict[str, bytes] = {}
        ctx: dict | None = None
        # F1.3 (rule 2) — assemble the ZIP from the stored, once-rendered objects.
        try:
            stored_rows = (
                (
                    await session.execute(
                        select(ReportObject).where(
                            cast(ReportObject.report_id, String) == report_id,
                            cast(ReportObject.tenant_id, String) == tenant_id,
                            ReportObject.format.in_(_BUNDLE_FORMATS),
                        )
                    )
                )
                .scalars()
                .all()
            )
            valid = [r for r in stored_rows if r.object_key]
            if len(valid) >= 9:
                ctx = await build_ragnarok_context(
                    session, report=report, tier=tier_str, scan_id=effective_scan_id
                )
                for ro in valid:
                    data = download_by_key(ro.object_key)
                    if data is not None:
                        files[_bundle_object_name(ctx, ro.format, ro.document or "full_report")] = (
                            data
                        )
        except Exception:  # noqa: BLE001 — stored read is best-effort; fall back to render
            logger.warning("ragnarok_bundle_stored_read_failed", extra={"report_id": report_id})
            files = {}
        # Rule 3: a nine-file ZIP never contains six — if the stored set is
        # incomplete (old scans, a failed object), render the whole bundle fresh.
        if len(files) < 9:
            try:
                rd, jctx = await build_report_export_payload(
                    session,
                    tenant_id=tenant_id,
                    report_id=report_id,
                    scan_id=effective_scan_id,
                    tier=tier_str,
                    include_minio=True,
                    sync_ai=False,
                )
                projected = _classify_for_tier(rd, _ReportTier(tier_str))
                # F1.1 — one shared context drives cover meta, brand and filenames.
                ctx = await build_ragnarok_context(
                    session,
                    report=report,
                    report_data=rd,
                    template_context=jctx,
                    tier=tier_str,
                    scan_id=effective_scan_id,
                )
                domain = ctx.get("domain") or str(report.target or "report")
                date = report.created_at.date().isoformat() if report.created_at else ""
                files = _render_ragnarok_bundle(
                    projected, tier=tier_str, domain=domain, date=date, context=ctx
                )
            except HTTPException:
                raise
            except Exception:
                logger.exception("ragnarok_bundle_failed", extra={"report_id": report_id})
                raise HTTPException(
                    status_code=503, detail="Report bundle is temporarily unavailable."
                ) from None
        # F6.1/F6.2 (rule 3) — a nine-file ZIP never contains six. If the bundle still
        # lacks a file after the fresh render (typically the 3 PDFs when no engine is
        # available), fail closed with 503 rather than shipping an incomplete archive.
        pdf_count = sum(1 for n in files if n.lower().endswith(".pdf"))
        if len(files) < 9 or pdf_count < 3:
            logger.warning(
                "report_bundle_incomplete",
                extra={
                    "event": "report_bundle_incomplete",
                    "report_id": report_id,
                    "files_n": len(files),
                    "pdf_n": pdf_count,
                },
            )
            raise HTTPException(status_code=503, detail="pdf_backend_unavailable")
        zip_name = _bundle_filename(ctx or {}, "bundle", "zip")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    buf.seek(0)
    return StreamingResponse(
        io.BytesIO(buf.read()),
        media_type="application/zip",
        headers={"Content-Disposition": _attachment_content_disposition(zip_name)},
    )


# ---------------------------------------------------------------------------
# ARG-024 — Unified ReportService entry point
# ---------------------------------------------------------------------------


class GenerateReportRequest(BaseModel):
    """Request body for ``POST /reports/generate`` (ARG-024)."""

    model_config = ConfigDict(extra="forbid")

    scan_id: StrictStr | None = Field(default=None, max_length=128)
    report_id: StrictStr | None = Field(default=None, max_length=128)
    tier: ReportTier = ReportTier.MIDGARD
    format: ReportFormat = ReportFormat.JSON


class GenerateReportMetadata(BaseModel):
    """Inline metadata returned alongside the bundle (X-Argus-* headers mirror)."""

    model_config = ConfigDict(extra="forbid")

    tier: StrictStr
    format: StrictStr
    sha256: StrictStr
    size_bytes: int
    mime_type: StrictStr


def _bundle_response(bundle: ReportBundle) -> StreamingResponse:
    """Wrap a :class:`ReportBundle` in a streaming HTTP response with headers."""
    fname = bundle.filename(stem=f"report-{bundle.tier.value}")
    headers = {
        "Content-Disposition": _attachment_content_disposition(fname),
        "Content-Length": str(bundle.size_bytes),
        "X-Argus-Report-Tier": bundle.tier.value,
        "X-Argus-Report-Format": bundle.format.value,
        "X-Argus-Report-SHA256": bundle.sha256,
        "X-Argus-Report-Size-Bytes": str(bundle.size_bytes),
    }
    return StreamingResponse(
        io.BytesIO(bundle.content),
        media_type=bundle.mime_type,
        headers=headers,
    )


@router.post(
    "/generate",
    response_class=StreamingResponse,
    status_code=status.HTTP_200_OK,
    summary="Generate a tier × format report bundle (ARG-024 ReportService)",
    responses={
        200: {"description": "Report bundle (binary)"},
        400: _REPORT_HTTP_ERROR_RESPONSES[400],
        404: _REPORT_HTTP_ERROR_RESPONSES[404],
        422: _REPORT_HTTP_ERROR_RESPONSES[422],
        503: _REPORT_HTTP_ERROR_RESPONSES[503],
    },
)
async def generate_report_bundle(
    req: GenerateReportRequest,
    tenant_id: str = Depends(get_current_tenant_id),
) -> StreamingResponse:
    """Generate a ``ReportBundle`` for ``(scan_id|report_id, tier, format)``.

    Tenant-scoped via ``X-Tenant-ID`` header (or default tenant when unset).
    Returns the report bytes inline (``Content-Disposition: attachment``)
    plus ``X-Argus-Report-*`` metadata headers — including a SHA-256 the
    caller MUST verify before trusting the artifact (tamper evidence).
    """
    if not req.scan_id and not req.report_id:
        raise HTTPException(
            status_code=400,
            detail="At least one of scan_id or report_id must be provided",
        )

    # EXP-DL-08 / REAL-PIPE-10 — fail-closed tier gate on the customer generate path:
    # a caller may not render another tier than the one bound to the scan's profile.
    # Any-tier rendering stays on the admin router only.
    #
    # The gate MUST key off the SAME record ``ReportService`` will load. Its
    # ``_load_report`` prefers ``report_id`` (report_id wins), so when report_id is
    # present we resolve the gate scan from THAT report's own scan — never a
    # caller-supplied scan_id that might belong to a cheaper tier — and reject a
    # mismatched scan_id outright (authz field-mismatch / TOCTOU defence).
    async with async_session_factory() as _gate_session:
        await set_session_tenant(_gate_session, tenant_id)
        if req.report_id:
            rep = (
                await _gate_session.execute(
                    select(Report).where(
                        cast(Report.id, String) == req.report_id,
                        cast(Report.tenant_id, String) == tenant_id,
                    )
                )
            ).scalar_one_or_none()
            if rep is None:
                raise HTTPException(status_code=404, detail="Report not found")
            gate_scan_id: str | None = await resolve_scan_id_for_report(
                _gate_session, tenant_id, str(rep.id), rep, scan_id_hint=None
            )
            if req.scan_id and str(req.scan_id) != str(gate_scan_id or ""):
                raise HTTPException(
                    status_code=403,
                    detail="scan_id does not match the report's scan.",
                )
        else:
            gate_scan_id = req.scan_id
        await assert_report_tier_entitled(
            _gate_session, tenant_id=tenant_id, scan_id=gate_scan_id, tier=req.tier.value
        )

    service = ReportService()
    try:
        bundle = await service.generate(
            tenant_id=tenant_id,
            scan_id=req.scan_id,
            report_id=req.report_id,
            tier=req.tier,
            fmt=req.format,
        )
    except ReportNotFoundError:  # _load_report_data when no Report row for this tenant/ids
        raise HTTPException(status_code=404, detail="Report not found") from None
    except ReportGenerationError as exc:
        logger.warning(
            "report_bundle_generation_failed",
            extra={
                "event": "report_bundle_generation_failed",
                "format": req.format.value,
                "tier": req.tier.value,
            },
            exc_info=exc,
        )
        raise HTTPException(
            status_code=503,
            detail=f"Report generation unavailable for {req.format.value}",
        ) from None
    except ValueError as exc:
        # Client-facing validation only — no tracebacks (exception handlers strip internals).
        logger.warning(
            "report_bundle_bad_request",
            extra={"event": "report_bundle_bad_request"},
            exc_info=exc,
        )
        raise HTTPException(status_code=400, detail=str(exc)) from None

    return _bundle_response(bundle)
