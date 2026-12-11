"""Shared enqueue logic for tier×format report bundles (API + post-scan hook)."""

from __future__ import annotations

import logging
import uuid
from typing import Any, Literal

from sqlalchemy import String, cast, delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.schemas import DEFAULT_GENERATE_ALL_FORMATS
from src.core.config import settings
from src.db.models import ArtifactLedger as ArtifactLedgerModel
from src.db.models import Finding as FindingModel
from src.db.models import Report as ReportModel
from src.db.models import ReportObject as ReportObjectModel
from src.db.models import ReportShareLink as ReportShareLinkModel
from src.db.models import Scan

logger = logging.getLogger(__name__)


# generation_status values that mean a report is still being produced. GC must
# never touch one — deleting an in-flight report orphans its in-progress artifacts
# and races a concurrent bundle. Only terminal rows are GC candidates.
_NON_TERMINAL_STATUSES: frozenset[str] = frozenset({"pending", "processing", "queued"})


def _select_gc_targets(rows: list[tuple[str, Any, Any, Any, Any]]) -> list[str]:
    """Pick the report rows that are safe to GC — PURE, so the scoping is testable.

    ``rows`` is ``[(report_id, report_metadata, assigned_to, compliance_tags,
    generation_status), ...]``. A row is a GC target ONLY when ALL hold:

    * it is an auto-generated generate-all *bundle* row (``report_metadata.generate_all
      is True``) — excludes the finalize/base report and single-tier API reports;
    * it is not operator-owned (``assigned_to`` unset) and carries no
      ``compliance_tags`` (operator retention signals);
    * its ``generation_status`` is terminal (not pending/processing/queued) — never
      delete an in-flight report out from under a concurrent generation.

    Share-linked reports and reports that are a parent of another report are excluded
    separately in :func:`_gc_prior_reports` (those need a DB lookup).
    """
    out: list[str] = []
    for rid, md, assigned_to, compliance_tags, generation_status in rows:
        if assigned_to or compliance_tags:
            continue
        if str(generation_status or "").strip().lower() in _NON_TERMINAL_STATUSES:
            continue
        if isinstance(md, dict) and md.get("generate_all") is True:
            out.append(str(rid))
    return out


def _delete_report_objects_best_effort(object_keys: list[str], scan_id: str) -> None:
    """Delete prior-bundle MinIO objects. Best-effort, per-key logged, never raises."""
    if not object_keys:
        return
    try:
        from src.storage.s3 import _get_client

        client = _get_client()
        bucket = settings.minio_reports_bucket
    except Exception:  # noqa: BLE001 — storage unavailable; row GC already done
        logger.warning(
            "report_gc_storage_unavailable",
            extra={"event": "report_gc_storage_unavailable", "scan_id": scan_id},
        )
        return
    for key in object_keys:
        if not key:
            continue
        try:
            client.delete_object(Bucket=bucket, Key=key)
        except Exception:  # noqa: BLE001 — one object failing must not abort the rest
            logger.warning(
                "report_gc_object_delete_failed",
                extra={
                    "event": "report_gc_object_delete_failed",
                    "scan_id": scan_id,
                    "object_key": key,
                },
            )


async def _gc_prior_reports(session: AsyncSession, tenant_id: str, scan_id: str) -> int:
    """GC the scan's PRIOR generate-all bundle reports before a new bundle is created.

    Idempotency/GC (§1): each generate-all created a fresh set of rows/objects and
    never removed the old ones, so a scan accumulated N report_ids per tier and N×
    MinIO objects. Keep only the newest bundle.

    SAFETY — ``findings.report_id`` and ``artifact_ledger.report_id`` are
    ``ON DELETE CASCADE`` (NOT set-null), so a blanket report delete would destroy
    the scan's findings and artifact accounting. We therefore (1) scope the delete to
    auto-bundle rows only (:func:`_select_gc_targets`), (2) NULL those scan-scoped FK
    references first so they survive, then (3) delete the report rows (``report_objects``
    cascade away with them). MinIO objects are removed best-effort, after the row delete
    is flushed, with per-key logging. Gated by ``report_gc_enabled``.
    """
    if not getattr(settings, "report_gc_enabled", True):
        return 0
    rows = (
        await session.execute(
            select(
                ReportModel.id,
                ReportModel.report_metadata,
                ReportModel.assigned_to,
                ReportModel.compliance_tags,
                ReportModel.generation_status,
            ).where(
                cast(ReportModel.scan_id, String) == scan_id,
                cast(ReportModel.tenant_id, String) == tenant_id,
            )
        )
    ).all()
    ids = _select_gc_targets([(r[0], r[1], r[2], r[3], r[4]) for r in rows])
    if not ids:
        return 0

    # Exclude reports an operator can still reach: an existing share link (its token
    # URL would 404 after delete) or a report that is the parent of another report.
    # Both FK-CASCADE off reports, so they must be protected explicitly.
    shared = set(
        (
            await session.execute(
                select(ReportShareLinkModel.report_id).where(
                    ReportShareLinkModel.report_id.in_(ids),
                    cast(ReportShareLinkModel.tenant_id, String) == tenant_id,
                )
            )
        )
        .scalars()
        .all()
    )
    parents = set(
        (
            await session.execute(
                select(ReportModel.parent_report_id).where(
                    ReportModel.parent_report_id.in_(ids),
                    cast(ReportModel.tenant_id, String) == tenant_id,
                )
            )
        )
        .scalars()
        .all()
    )
    ids = [rid for rid in ids if rid not in shared and rid not in parents]
    if not ids:
        return 0

    # Capture the MinIO keys of the doomed reports BEFORE deleting (report_objects
    # rows cascade away with the report row, so this must happen first).
    object_keys = list(
        (
            await session.execute(
                select(ReportObjectModel.object_key).where(
                    ReportObjectModel.report_id.in_(ids),
                    cast(ReportObjectModel.tenant_id, String) == tenant_id,
                )
            )
        )
        .scalars()
        .all()
    )

    # Preserve scan-scoped data that FK-CASCADEs off reports: null the refs first.
    await session.execute(
        update(FindingModel)
        .where(
            FindingModel.report_id.in_(ids),
            cast(FindingModel.tenant_id, String) == tenant_id,
        )
        .values(report_id=None)
    )
    await session.execute(
        update(ArtifactLedgerModel)
        .where(
            ArtifactLedgerModel.report_id.in_(ids),
            cast(ArtifactLedgerModel.tenant_id, String) == tenant_id,
        )
        .values(report_id=None)
    )

    await session.execute(delete(ReportModel).where(ReportModel.id.in_(ids)))
    await session.flush()
    _delete_report_objects_best_effort(object_keys, scan_id)
    logger.info(
        "report_gc_prior_bundle",
        extra={"event": "report_gc_prior_bundle", "scan_id": scan_id, "removed": len(ids)},
    )
    return len(ids)


# Legacy multi-tier set — retained for the admin "render any tier" operator tool
# (passed explicitly to ``enqueue_generate_all_bundle(tiers=...)``). Customer and
# post-scan bundles render exactly ONE tier (see ``report_tier_for_scan``).
GENERATE_ALL_REPORT_TIERS: tuple[str, ...] = ("midgard", "asgard", "valhalla")

# The three human-facing documents every tier renders (§1 deliverable matrix):
# Fix Actions, Executive Summary, Full Report. ``pdf`` and ``html`` are split into
# one file per document; machine formats use ``full_report``.
ReportDocument = Literal["fix_actions", "executive_summary", "full_report"]
REPORT_DOCUMENTS: tuple[ReportDocument, ...] = (
    "fix_actions",
    "executive_summary",
    "full_report",
)

# Per-tier customer bundle shape (§1) — identical for every tier now. 3 PDF + 3 HTML
# (one per document) + one each of the machine formats. ``xml`` stays available on
# demand (``download?format=xml``) but is NOT part of the default bundle. This
# replaces the old per-tier VALHALLA_REPORT_FORMATS pin.
TIER_BUNDLE: dict[str, int] = {"pdf": 3, "html": 3, "json": 1, "md": 1, "csv": 1}
TIER_BUNDLE_FORMATS: tuple[str, ...] = ("pdf", "html", "json", "md", "csv")

# Canonical scan_profile → report tier binding (§0.1 / §1). Exactly one tier is
# rendered per scan.
TIER_FOR_PROFILE: dict[str, str] = {
    "quick": "midgard",
    "light": "asgard",
    "deep": "valhalla",
}
#: Fail-closed default tier for unknown/legacy scan profiles (cheapest tier — a
#: scan that did not resolve to a paid profile must never generate paid content).
DEFAULT_REPORT_TIER = "midgard"

# Deprecated alias (kept one release for importers): the bundle no longer pins a
# separate Valhalla format set — ``TIER_BUNDLE_FORMATS`` applies to all tiers.
VALHALLA_REPORT_FORMATS: tuple[str, ...] = ("json", "pdf", "xml", "html")

# Scan.options key — idempotency for automatic generate-all after successful scan completion.
POST_SCAN_GENERATE_ALL_BUNDLE_OPTION_KEY = "_argus_post_scan_generate_all_bundle_id"


def report_tier_for_scan(scan: Scan) -> str:
    """The single report tier for ``scan``, bound to its canonical scan_profile.

    R-01: exactly one tier per scan — ``quick→midgard``, ``light→asgard``,
    ``deep→valhalla``. An unknown / legacy / empty profile fails CLOSED to the
    cheapest tier (midgard) and logs ``report_tier_unknown_profile`` so paid
    content is never generated for a scan that did not resolve to a paid profile.
    """
    profile = str(getattr(scan, "scan_profile", "") or "").strip().lower()
    tier = TIER_FOR_PROFILE.get(profile)
    if tier is None:
        logger.warning(
            "report_tier_unknown_profile",
            extra={
                "event": "report_tier_unknown_profile",
                "scan_id": getattr(scan, "id", None),
                "scan_profile": profile or None,
            },
        )
        return DEFAULT_REPORT_TIER
    return tier


def report_tiers_for_scan(scan: Scan) -> tuple[str, ...]:
    """Tier set to generate for ``scan`` — exactly ONE tier (§1, R-01)."""
    return (report_tier_for_scan(scan),)


async def assert_report_tier_entitled(
    session: AsyncSession,
    *,
    tenant_id: str,
    scan_id: str | None,
    tier: str,
) -> str:
    """Fail-closed customer tier gate (EXP-DL-08 / REAL-PIPE-10).

    Raise ``HTTPException(403)`` when the scan is missing/unresolvable OR the
    requested ``tier`` is not the one bound to the scan's profile
    (``report_tier_for_scan``). A customer endpoint can therefore never render or
    generate another tier's report, and a report whose scan was deleted
    (``scan_id`` set null) is denied rather than served ungated. Returns the
    entitled tier string on success. Any-tier rendering stays admin-only.
    """
    from fastapi import HTTPException  # local import: keep fastapi out of worker import path

    want = str(tier or "").strip().lower()
    if not scan_id:
        raise HTTPException(
            status_code=403,
            detail="This report is not available: no scan is linked to it.",
        )
    scan = (
        await session.execute(
            select(Scan).where(
                cast(Scan.id, String) == scan_id,
                cast(Scan.tenant_id, String) == tenant_id,
            )
        )
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(
            status_code=403,
            detail="This report is not available for the scan's plan.",
        )
    entitled = report_tier_for_scan(scan)
    if want != entitled:
        raise HTTPException(
            status_code=403,
            detail="This report tier is not available for the scan's plan.",
        )
    return entitled


async def enqueue_generate_all_bundle(
    session: AsyncSession,
    tenant_id: str,
    scan_id: str,
    formats: list[str],
    *,
    set_post_scan_idempotency_flag: bool = False,
    tiers: list[str] | None = None,
) -> tuple[str, list[str]] | None:
    """
    Create one Report row per (tier × format), same ordering as POST .../generate-all.

    When ``set_post_scan_idempotency_flag`` is True, sets ``Scan.options[POST_SCAN_GENERATE_ALL_BUNDLE_OPTION_KEY]``
    to the new ``bundle_id`` so a second completion pass does not enqueue duplicates.

    Returns ``(bundle_id, report_ids)`` or ``None`` if scan not found / idempotency skip.
    """
    result = await session.execute(
        select(Scan).where(
            cast(Scan.id, String) == scan_id,
            cast(Scan.tenant_id, String) == tenant_id,
        )
    )
    scan = result.scalar_one_or_none()
    if not scan:
        return None

    opts: dict[str, Any] = dict(scan.options or {})
    if set_post_scan_idempotency_flag and opts.get(POST_SCAN_GENERATE_ALL_BUNDLE_OPTION_KEY):
        return None

    # GC prior bundles for this scan so report rows/objects do not accumulate (×N).
    await _gc_prior_reports(session, tenant_id, scan_id)

    bundle_id = str(uuid.uuid4())
    if set_post_scan_idempotency_flag:
        opts[POST_SCAN_GENERATE_ALL_BUNDLE_OPTION_KEY] = bundle_id
        scan.options = opts

    # Customer / post-scan bundle → exactly one tier (R-01). The admin "render any
    # tier" operator tool may pass an explicit ``tiers`` list to override this.
    selected_tiers = list(tiers) if tiers is not None else list(report_tiers_for_scan(scan))

    # F1.5 — seed the customer bundle row(s) with the finalize anchor's
    # summary/technologies so the row carries real severity counts and the web
    # summary is right even before the render pipeline finishes.
    anchor_summary: dict[str, Any] = {}
    anchor_tech: Any = None
    try:
        anchor_rows = (
            await session.execute(
                select(ReportModel).where(
                    cast(ReportModel.scan_id, String) == scan_id,
                    cast(ReportModel.tenant_id, String) == tenant_id,
                )
            )
        ).scalars().all()
        for r in anchor_rows:
            if (r.report_metadata or {}).get("role") == "anchor":
                anchor_summary = dict(r.summary or {})
                anchor_tech = r.technologies
                break
    except Exception:  # noqa: BLE001 — seeding is best-effort; the pipeline recomputes
        logger.debug("bundle_anchor_summary_copy_failed", exc_info=True)

    report_ids: list[str] = []
    meta_extra = "post_scan_complete" if set_post_scan_idempotency_flag else None
    for tier in selected_tiers:
        # ONE report row per tier, carrying ALL its bundle formats in
        # requested_formats and the three documents in report_metadata["documents"].
        # The pipeline renders every (format × document) from this single row, so a
        # scan ends with exactly one report_id per tier. The bundle shape is now
        # tier-independent (§1): the five bundle formats, constrained from whatever
        # the caller requested; pdf/html are split into the three documents at
        # render time. ``xml`` is download-on-demand, not part of the bundle.
        requested = [f for f in (formats or []) if f in TIER_BUNDLE_FORMATS]
        tier_formats = list(dict.fromkeys(requested)) or list(TIER_BUNDLE_FORMATS)
        rid = str(uuid.uuid4())
        report_ids.append(rid)
        md: dict[str, Any] = {
            "bundle_id": bundle_id,
            "generate_all": True,
            "documents": list(REPORT_DOCUMENTS),
        }
        if meta_extra:
            md["source"] = meta_extra
        session.add(
            ReportModel(
                id=rid,
                tenant_id=tenant_id,
                scan_id=scan_id,
                target=scan.target_url,
                tier=tier,
                document="full_report",
                generation_status="pending",
                requested_formats=tier_formats,
                summary=dict(anchor_summary),
                technologies=anchor_tech,
                report_metadata=md,
            )
        )
    return bundle_id, report_ids


def schedule_generate_all_reports_task_safe(
    tenant_id: str,
    scan_id: str,
    bundle_id: str,
    report_ids: list[str],
) -> None:
    """Fire-and-forget Celery task; logs structured error without leaking internals."""
    try:
        from src.tasks import generate_all_reports_task

        generate_all_reports_task.delay(tenant_id, scan_id, bundle_id, report_ids)
    except Exception:
        logger.exception(
            "post_scan_generate_all_schedule_failed",
            extra={
                "event": "post_scan_generate_all_schedule_failed",
                "scan_id": scan_id,
                "tenant_id": tenant_id,
                "bundle_id": bundle_id,
            },
        )


def default_post_scan_generate_all_formats() -> list[str]:
    """Formats for automatic post-scan bundle (must match generate-all API default)."""
    return list(DEFAULT_GENERATE_ALL_FORMATS)
