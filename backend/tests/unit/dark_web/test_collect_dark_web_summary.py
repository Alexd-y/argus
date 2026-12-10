"""F3-E3 / REAL-VAL-11: the report-side DWM summary collector.

When there are NO observation rows, ``_collect_dark_web_summary`` must still
return an EXPLICIT gate-derived status (disabled / not_entitled / not_collected)
instead of ``None`` — a bare ``None`` erased the reason a Full Surface scan that
opted in produced nothing. When rows DO exist, the masked identity / secret form
mirrored into the provenance JSON round-trips back out (no dedicated columns).
"""

from __future__ import annotations

import types
from datetime import UTC, datetime

import pytest
from src.reports.data_collector import _collect_dark_web_summary


class _FakeResult:
    def __init__(self, rows: list) -> None:
        self._rows = rows

    def scalars(self) -> _FakeResult:
        return self

    def all(self) -> list:
        return self._rows


class _FakeSession:
    def __init__(self, rows: list) -> None:
        self._rows = rows

    async def execute(self, *_a, **_k) -> _FakeResult:
        return _FakeResult(self._rows)


def _row(**over) -> types.SimpleNamespace:
    base = {
        "id": "obs-1",
        "selector_kind": "email",
        "selector_value_hash": "h" * 64,
        "finding_id": None,
        "source_network": "breach_db",
        "source_ref": "dehashed:LeakA",
        "exposure_type": "credential",
        "severity": "high",
        "confidence": "likely",
        "evidence_tier": 2,
        "observed_at": datetime(2024, 1, 2, tzinfo=UTC),
        "raw_object_key": None,
        "raw_sha256": "a" * 64,
        "chain_hash": "",
        "redacted_summary": "[credential/breach_db] Account v***@corp.test in breach 'LeakA'.",
        "collector": "breach_dehashed@1",
        "provenance": {
            "collector": "breach_dehashed@1",
            "masked_identity": "v***@corp.test",
            "secret_kind": "hashed",
            "algorithm": "bcrypt",
        },
        "created_at": datetime(2024, 1, 2, tzinfo=UTC),
    }
    base.update(over)
    return types.SimpleNamespace(**base)


@pytest.mark.asyncio
async def test_zero_rows_disabled_when_global_off(monkeypatch: pytest.MonkeyPatch) -> None:
    # Per-scan opted in, but the global flag is off -> honest "disabled", never None.
    monkeypatch.setattr(
        "src.core.config.settings.dark_web_monitoring_enabled", False, raising=False
    )
    monkeypatch.setattr(
        "src.intel.dark_web.entitlement.tenant_has_dwm_entitlement",
        _async_const(True),
    )
    out = await _collect_dark_web_summary(
        _FakeSession([]),
        "tenant-1",
        "scan-1",
        "corp.test",
        scan_options={"dark_web": {"enabled": True}},
    )
    assert out is not None
    assert out["status"] == "disabled"
    assert out["observation_count"] == 0


@pytest.mark.asyncio
async def test_zero_rows_not_entitled(monkeypatch: pytest.MonkeyPatch) -> None:
    # Global on + opted in, but the tenant is NOT entitled -> "not_entitled".
    monkeypatch.setattr("src.core.config.settings.dark_web_monitoring_enabled", True, raising=False)
    monkeypatch.setattr(
        "src.intel.dark_web.entitlement.tenant_has_dwm_entitlement",
        _async_const(False),
    )
    out = await _collect_dark_web_summary(
        _FakeSession([]),
        "tenant-1",
        "scan-1",
        "corp.test",
        scan_options={"dark_web": {"enabled": True}},
    )
    assert out is not None
    assert out["status"] == "not_entitled"


@pytest.mark.asyncio
async def test_zero_rows_not_collected_when_all_gates_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # All three gates pass but no sweep rows yet -> honest "not_collected".
    monkeypatch.setattr("src.core.config.settings.dark_web_monitoring_enabled", True, raising=False)
    monkeypatch.setattr(
        "src.intel.dark_web.entitlement.tenant_has_dwm_entitlement",
        _async_const(True),
    )
    out = await _collect_dark_web_summary(
        _FakeSession([]),
        "tenant-1",
        "scan-1",
        "corp.test",
        scan_options={"dark_web": {"enabled": True}},
    )
    assert out is not None
    assert out["status"] == "not_collected"


@pytest.mark.asyncio
async def test_rows_present_round_trips_credential_meta() -> None:
    out = await _collect_dark_web_summary(
        _FakeSession([_row()]),
        "tenant-1",
        "scan-1",
        "corp.test",
    )
    assert out is not None
    assert out["status"] == "present"
    assert out["observation_count"] == 1
    obs = out["observations"][0]
    assert obs["masked_identity"] == "v***@corp.test"
    assert obs["secret_kind"] == "hashed"
    assert obs["algorithm"] == "bcrypt"


@pytest.mark.asyncio
async def test_rows_present_missing_meta_defaults_empty() -> None:
    # A legacy row whose provenance has no credential meta -> empty strings, not crash.
    out = await _collect_dark_web_summary(
        _FakeSession([_row(provenance={"collector": "x"})]),
        "tenant-1",
        "scan-1",
        "corp.test",
    )
    obs = out["observations"][0]
    assert obs["masked_identity"] == ""
    assert obs["secret_kind"] == ""
    assert obs["algorithm"] == ""


def _async_const(value):
    async def _f(*_a, **_k):
        return value

    return _f
