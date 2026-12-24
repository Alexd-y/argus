"""Product-tier ceiling (§2): resolution, clamping matrix, fail-open semantics."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from src.quota.tier import (
    PRODUCT_TIER_REPORT_CEILING,
    clamp_report_tier,
    clamp_report_tier_str,
    resolve_product_tier,
)
from src.reports.report_bundle import ReportTier


def _session_returning(plan: str | None):
    result = MagicMock()
    result.scalar_one_or_none.return_value = plan
    session = MagicMock()
    session.execute = AsyncMock(return_value=result)
    return session


@pytest.mark.asyncio
async def test_resolve_reads_latest_subscription_plan():
    session = _session_returning("premium")
    assert await resolve_product_tier(session, "t-1") == "premium"


@pytest.mark.asyncio
async def test_resolve_unknown_plan_falls_back_to_free():
    assert await resolve_product_tier(_session_returning("enterprise"), "t-1") == "free"
    assert await resolve_product_tier(_session_returning(None), "t-1") == "free"


@pytest.mark.asyncio
async def test_resolve_db_failure_fails_open_to_none():
    session = MagicMock()
    session.execute = AsyncMock(side_effect=RuntimeError("db down"))
    assert await resolve_product_tier(session, "t-1") is None


@pytest.mark.asyncio
async def test_resolve_missing_tenant_is_free():
    assert await resolve_product_tier(None, "") == "free"


@pytest.mark.parametrize(
    ("product", "requested", "expected"),
    [
        ("free", ReportTier.MIDGARD, ReportTier.MIDGARD),
        ("free", ReportTier.ASGARD, ReportTier.MIDGARD),
        ("free", ReportTier.VALHALLA, ReportTier.MIDGARD),
        ("standard", ReportTier.MIDGARD, ReportTier.MIDGARD),
        ("standard", ReportTier.ASGARD, ReportTier.ASGARD),
        ("standard", ReportTier.VALHALLA, ReportTier.ASGARD),
        ("premium", ReportTier.MIDGARD, ReportTier.MIDGARD),
        ("premium", ReportTier.ASGARD, ReportTier.ASGARD),
        ("premium", ReportTier.VALHALLA, ReportTier.VALHALLA),
        ("enterprise", ReportTier.VALHALLA, ReportTier.MIDGARD),  # unknown -> conservative
        ("", ReportTier.ASGARD, ReportTier.MIDGARD),
    ],
)
def test_clamp_matrix(product, requested, expected):
    assert clamp_report_tier(requested, product) is expected


@pytest.mark.asyncio
async def test_clamp_str_free_ceiling():
    session = _session_returning("free")
    assert await clamp_report_tier_str(session, "t-1", "asgard") == "midgard"
    assert await clamp_report_tier_str(session, "t-1", "valhalla") == "midgard"
    assert await clamp_report_tier_str(session, "t-1", "midgard") == "midgard"


@pytest.mark.asyncio
async def test_clamp_str_standard_ceiling():
    session = _session_returning("standard")
    assert await clamp_report_tier_str(session, "t-1", "valhalla") == "asgard"
    assert await clamp_report_tier_str(session, "t-1", "asgard") == "asgard"


@pytest.mark.asyncio
async def test_clamp_str_premium_pass_through():
    session = _session_returning("premium")
    assert await clamp_report_tier_str(session, "t-1", "valhalla") == "valhalla"


@pytest.mark.asyncio
async def test_clamp_str_db_failure_passes_through(monkeypatch):
    async def _boom(session, tenant_id):
        return None

    monkeypatch.setattr("src.quota.tier.resolve_product_tier", _boom)
    assert await clamp_report_tier_str(MagicMock(), "t-1", "asgard") == "asgard"


@pytest.mark.asyncio
async def test_clamp_str_unknown_tier_passes_through():
    session = _session_returning("free")
    assert await clamp_report_tier_str(session, "t-1", "garbage") == "garbage"


def test_ceiling_map_matches_quota_tiers():
    assert set(PRODUCT_TIER_REPORT_CEILING) == {"free", "standard", "premium"}
