"""The DWM collection gates — global flag + per-scan opt-in (§2: entitlement
no longer gates collection; it survives as a report-side/upsell resolver)."""

from __future__ import annotations

from src.intel.dark_web.contracts import DarkWebReportStatus
from src.intel.dark_web.gates import evaluate_dark_web_gate, resolve_entitlement

_ENABLED = {"dark_web": {"enabled": True}}


def test_collection_gates_pass() -> None:
    d = evaluate_dark_web_gate(_ENABLED, settings_enabled=True)
    assert d.allowed is True
    assert d.status == DarkWebReportStatus.NOT_COLLECTED


def test_global_off_disables() -> None:
    d = evaluate_dark_web_gate(_ENABLED, settings_enabled=False)
    assert d.allowed is False
    assert d.status == DarkWebReportStatus.DISABLED


def test_not_opted_in_disables() -> None:
    d = evaluate_dark_web_gate({"dark_web": {"enabled": False}}, settings_enabled=True)
    assert d.allowed is False
    assert d.status == DarkWebReportStatus.DISABLED


def test_entitlement_does_not_gate_collection() -> None:
    # §2: DWM data is collected for every tenant; the report tier decides what
    # is shown. The gate signature no longer takes an entitlement at all.
    d = evaluate_dark_web_gate(_ENABLED, settings_enabled=True)
    assert d.allowed is True
    assert d.status == DarkWebReportStatus.NOT_COLLECTED


def test_resolve_entitlement_still_fail_closed() -> None:
    # Commercial resolver kept for report-side/upsell use — unchanged semantics.
    assert resolve_entitlement() is False
    assert resolve_entitlement(tenant_entitled=None) is False
    assert resolve_entitlement(tenant_entitled=True) is True
    assert resolve_entitlement(tenant_entitled=False) is False


def test_prefilter_allows_without_entitlement() -> None:
    from src.intel.dark_web.gates import pipeline_prefilter_allows

    allowed, status, flags = pipeline_prefilter_allows(_ENABLED, settings_enabled=True)
    assert allowed is True
    assert status == DarkWebReportStatus.NOT_COLLECTED
    assert flags["enabled"] is True


def test_gate_carries_flags() -> None:
    d = evaluate_dark_web_gate(
        {"dark_web": {"enabled": True, "include_findings": False}},
        settings_enabled=True,
    )
    assert d.flags["enabled"] is True
    assert d.flags["include_findings"] is False
