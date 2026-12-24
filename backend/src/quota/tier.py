"""Product-tier resolution and report-tier ceiling (§2, plan 2026-12-22).

Product tier (free/standard/premium) is a COMMERCIAL ceiling on report
content. The scan engine is identical for every tier — ``orchestration/``
never consumes the product tier as an aggressiveness parameter, and
``progress.py`` carries no paid-only collection branches either (verified).
The tier only clamps which report family a tenant's report renders at:

    free     -> midgard ceiling
    standard -> asgard  ceiling
    premium  -> valhalla ceiling

A requested tier above the ceiling is clamped down; at or below it passes
through unchanged. Clamping happens at render chokepoints
(``ReportService.generate``, the scan-pipeline render, and the on-demand
export payload) — Report rows keep the REQUESTED tier in the DB column;
the effective content tier is what ships.

Resolution mirrors ``api.routers.quota._resolve_tier``: the latest
Subscription plan wins, anything unrecognized falls back to ``free``
(the data-driven default). A DB failure fails OPEN (resolution returns
``None`` and callers skip clamping) so a transient error never silently
downgrades a paid tenant's report.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import String, cast, select

from src.db.models import Subscription
from src.quota.service import TIER_SCANS
from src.reports.report_bundle import ReportTier

logger = logging.getLogger(__name__)

#: Report families ordered by content richness (low -> high).
_REPORT_TIER_RANK: dict[ReportTier, int] = {
    ReportTier.MIDGARD: 1,
    ReportTier.ASGARD: 2,
    ReportTier.VALHALLA: 3,
}

#: Commercial ceiling per product tier (§2 table).
PRODUCT_TIER_REPORT_CEILING: dict[str, ReportTier] = {
    "free": ReportTier.MIDGARD,
    "standard": ReportTier.ASGARD,
    "premium": ReportTier.VALHALLA,
}


async def resolve_product_tier(session: Any, tenant_id: str) -> str | None:
    """Resolve the tenant's product tier from its latest Subscription row.

    Returns ``"free"`` when no row matches (the conservative §2 default),
    or ``None`` when the lookup itself failed (DB error) — callers then
    skip clamping instead of downgrading on a transient failure.
    """
    if session is None or not tenant_id:
        return "free"
    try:
        result = await session.execute(
            select(Subscription.plan)
            .where(cast(Subscription.tenant_id, String) == tenant_id)
            .order_by(Subscription.created_at.desc())
            .limit(1)
        )
        plan = (result.scalar_one_or_none() or "").lower()
    except Exception:  # noqa: BLE001 - infra failure must not break report rendering
        logger.warning(
            "product_tier_resolution_failed",
            extra={"event": "product_tier_resolution_failed", "tenant_id": tenant_id},
        )
        return None
    return plan if plan in frozenset(TIER_SCANS.keys()) else "free"


def clamp_report_tier(requested: ReportTier, product_tier: str) -> ReportTier:
    """Clamp ``requested`` to the ceiling for ``product_tier`` (min by rank).

    Unknown product tiers get the conservative ``free`` ceiling.
    """
    ceiling = PRODUCT_TIER_REPORT_CEILING.get((product_tier or "").lower(), ReportTier.MIDGARD)
    if _REPORT_TIER_RANK[ceiling] < _REPORT_TIER_RANK[requested]:
        return ceiling
    return requested


async def clamp_report_tier_str(session: Any, tenant_id: str, tier_str: str) -> str:
    """Render-chokepoint helper: clamp ``tier_str`` by the tenant's product ceiling.

    Fail-open when resolution fails (logs); unrecognized tier strings pass
    through untouched (they normalize to midgard downstream — no leak).
    """
    product_tier = await resolve_product_tier(session, tenant_id)
    if product_tier is None:
        return tier_str
    try:
        requested = ReportTier(str(tier_str or "").lower())
    except ValueError:
        return tier_str
    effective = clamp_report_tier(requested, product_tier)
    if effective is not requested:
        logger.info(
            "report_tier_clamped",
            extra={
                "event": "report_tier_clamped",
                "tenant_id": tenant_id,
                "product_tier": product_tier,
                "requested": str(requested),
                "effective": str(effective),
            },
        )
    return str(effective)


__all__ = [
    "PRODUCT_TIER_REPORT_CEILING",
    "clamp_report_tier",
    "clamp_report_tier_str",
    "resolve_product_tier",
]
