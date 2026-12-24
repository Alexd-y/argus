"""The DWM collection gates + status resolution.

A DWM sweep runs when BOTH hold (§2, plan 2026-12-22 — data is always
collected; the product tier only cuts report output):
1. global:      ``settings.dark_web_monitoring_enabled``
2. per-scan:    ``options.dark_web.enabled``

Entitlement no longer gates COLLECTION. It survives as a commercial
resolver (``resolve_entitlement`` / ``entitlement.tenant_has_dwm_entitlement``)
for report-side and upsell messaging, and the ``not_entitled`` status value
remains in contracts for legacy rows. When a gate fails, the sweep does not
run and the report carries an explicit status (``disabled`` /
``not_collected``) — never fabricated data ("not run != not found").
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.core.config import settings
from src.intel.dark_web.contracts import DarkWebReportStatus
from src.recon.scan_options_dark_web import scan_dark_web_flags


@dataclass(frozen=True)
class DarkWebGateDecision:
    allowed: bool
    status: DarkWebReportStatus
    flags: dict[str, Any]


def resolve_entitlement(*, tenant_entitled: bool | None = None) -> bool:
    """Resolve whether the tenant is entitled to DWM — FAIL CLOSED.

    §2 (plan 2026-12-22): entitlement is NO LONGER a collection gate — DWM
    data is collected for every tenant and the report tier decides what is
    shown. This resolver is kept for report-side / upsell messaging; when it
    is used, entitlement MUST still be resolved server-side (see
    ``entitlement.tenant_has_dwm_entitlement``) and never trusted from a
    client-supplied options flag. Unknown (``None``) → NOT entitled (fail closed).
    """

    return bool(tenant_entitled) if tenant_entitled is not None else False


def pipeline_prefilter_allows(
    options: dict[str, Any] | None,
    *,
    settings_enabled: bool | None = None,
) -> tuple[bool, DarkWebReportStatus, dict[str, Any]]:
    """The two gates checkable WITHOUT a DB session: global flag + per-scan opt-in.

    Used by the pipeline triggers (which have no session) to decide whether to
    enqueue the sweep task. The task is the AUTHORITATIVE gate — it resolves
    entitlement server-side and denies if the tenant is not entitled. The
    prefilter deliberately does NOT assume entitlement.
    """

    flags = scan_dark_web_flags(options)
    global_on = (
        bool(getattr(settings, "dark_web_monitoring_enabled", False))
        if settings_enabled is None
        else bool(settings_enabled)
    )
    if not global_on or not bool(flags["enabled"]):
        return (False, DarkWebReportStatus.DISABLED, flags)
    return (True, DarkWebReportStatus.NOT_COLLECTED, flags)


def evaluate_dark_web_gate(
    options: dict[str, Any] | None,
    *,
    settings_enabled: bool | None = None,
) -> DarkWebGateDecision:
    """Evaluate the collection gates and return an allow/deny + explicit status.

    §2 (plan 2026-12-22): DWM collection is NOT entitlement-gated — data is
    always collected when the global flag + per-scan opt-in pass; the report
    tier decides what is SHOWN (``tier_classifier`` strips ``dark_web_monitoring``
    for midgard). Callers without a session should use
    :func:`pipeline_prefilter_allows` instead and let the task be authoritative.
    """

    allowed_prefilter, status, flags = pipeline_prefilter_allows(
        options, settings_enabled=settings_enabled
    )
    if not allowed_prefilter:
        return DarkWebGateDecision(False, status, flags)
    # Collection gates pass; the sweep may run. Until it does, status is "not_collected".
    return DarkWebGateDecision(True, DarkWebReportStatus.NOT_COLLECTED, flags)


__all__ = [
    "DarkWebGateDecision",
    "evaluate_dark_web_gate",
    "pipeline_prefilter_allows",
    "resolve_entitlement",
]
