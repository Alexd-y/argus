"""R-01 tier selection — exactly one report tier per scan, bound to scan_profile.

PROMPT-ragnarok-report-suite §1 / §6.1: quick→midgard, light→asgard, deep→valhalla;
unknown/legacy/empty profile fails closed to midgard (never generate paid content
for a scan that did not resolve to a paid profile).
"""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from src.reports.bundle_enqueue import (
    DEFAULT_REPORT_TIER,
    TIER_BUNDLE,
    TIER_BUNDLE_FORMATS,
    TIER_FOR_PROFILE,
    report_tier_for_scan,
    report_tiers_for_scan,
)


def _scan(scan_profile: str | None) -> SimpleNamespace:
    return SimpleNamespace(id="scan-1", scan_profile=scan_profile)


@pytest.mark.parametrize(
    ("profile", "tier"),
    [("quick", "midgard"), ("light", "asgard"), ("deep", "valhalla")],
)
def test_profile_maps_to_single_tier(profile: str, tier: str) -> None:
    assert report_tier_for_scan(_scan(profile)) == tier
    assert report_tiers_for_scan(_scan(profile)) == (tier,)


@pytest.mark.parametrize("profile", [None, "", "  ", "standard", "bogus", "QUICKX"])
def test_unknown_profile_fails_closed_to_midgard(
    profile: str | None, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="src.reports.bundle_enqueue"):
        assert report_tier_for_scan(_scan(profile)) == DEFAULT_REPORT_TIER == "midgard"
    assert any("report_tier_unknown_profile" in r.message for r in caplog.records)


def test_profile_is_case_insensitive() -> None:
    assert report_tier_for_scan(_scan("DEEP")) == "valhalla"
    assert report_tier_for_scan(_scan(" Light ")) == "asgard"


def test_known_profile_does_not_warn(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="src.reports.bundle_enqueue"):
        report_tier_for_scan(_scan("deep"))
    assert not any("report_tier_unknown_profile" in r.message for r in caplog.records)


def test_tier_binding_table_is_exhaustive() -> None:
    assert TIER_FOR_PROFILE == {"quick": "midgard", "light": "asgard", "deep": "valhalla"}


def test_bundle_shape_constants() -> None:
    # 3 PDF + 3 HTML (one per document) + one each of the machine formats.
    assert TIER_BUNDLE == {"pdf": 3, "html": 3, "json": 1, "md": 1, "csv": 1}
    # xml is download-on-demand, never part of the default bundle.
    assert "xml" not in TIER_BUNDLE_FORMATS
    assert set(TIER_BUNDLE_FORMATS) == {"pdf", "html", "json", "md", "csv"}
