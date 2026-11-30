"""Catalog invariants + probe dispatch/status mapping (admin /admin/system)."""
from __future__ import annotations

from typing import Any

import pytest

from src.integrations import catalog, probes
from src.integrations.probes import _BALANCE_DISPATCH, _TEST_DISPATCH


def test_catalog_ids_unique_and_fields_present() -> None:
    ids = [s.id for s in catalog.CATALOG]
    assert len(ids) == len(set(ids)), "duplicate resource ids"
    for spec in catalog.CATALOG:
        assert spec.fields, f"{spec.id} has no fields"
        for f in spec.fields:
            assert f.env_name and f.env_name.isupper()


def test_every_referenced_probe_exists() -> None:
    # A catalog entry must never reference a probe id that has no implementation.
    for spec in catalog.CATALOG:
        if spec.test is not None:
            assert spec.test in _TEST_DISPATCH, f"{spec.id}: missing test probe {spec.test}"
        if spec.balance is not None:
            assert spec.balance in _BALANCE_DISPATCH, f"{spec.id}: missing balance probe {spec.balance}"


def test_by_id_and_groups() -> None:
    assert catalog.by_id("openai") is not None
    assert catalog.by_id("nope") is None
    assert catalog.GROUP_CLOUD_LLM in catalog.groups()


async def test_test_connection_not_configured_without_key() -> None:
    spec = catalog.by_id("openai")
    result = await probes.test_connection(spec, {})
    assert result.status == "not_configured"
    assert result.ok is False


async def test_test_connection_ok_on_200(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(*_a: Any, **_k: Any) -> tuple[int, Any]:
        return 200, {"data": []}

    monkeypatch.setattr(probes, "_probe_request", fake)
    result = await probes.test_connection(catalog.by_id("openai"), {"OPENAI_API_KEY": "sk-x"})
    assert result.ok is True and result.status == "ok"
    assert result.latency_ms is not None


async def test_test_connection_auth_failed_on_401(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(*_a: Any, **_k: Any) -> tuple[int, Any]:
        return 401, {"error": "bad key"}

    monkeypatch.setattr(probes, "_probe_request", fake)
    result = await probes.test_connection(catalog.by_id("shodan"), {"SHODAN_API_KEY": "x"})
    assert result.ok is False and result.status == "auth_failed"


async def test_test_connection_unreachable_on_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*_a: Any, **_k: Any) -> tuple[int, Any]:
        raise ConnectionError("no route")

    monkeypatch.setattr(probes, "_probe_request", boom)
    result = await probes.test_connection(catalog.by_id("github"), {"GITHUB_TOKEN": "t"})
    assert result.status == "unreachable"


async def test_test_connection_unsupported_for_no_probe() -> None:
    spec = catalog.by_id("hibp")  # test=None
    result = await probes.test_connection(spec, {"HIBP_API_KEY": "x"})
    assert result.status == "unsupported"


async def test_check_balance_none_when_unsupported() -> None:
    assert await probes.check_balance(catalog.by_id("openai"), {"OPENAI_API_KEY": "x"}) is None


async def test_check_balance_deepseek_parses_total(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(*_a: Any, **_k: Any) -> tuple[int, Any]:
        return 200, {"balance_infos": [{"currency": "USD", "total_balance": "12.34"}]}

    monkeypatch.setattr(probes, "_probe_request", fake)
    bal = await probes.check_balance(catalog.by_id("deepseek"), {"DEEPSEEK_API_KEY": "x"})
    assert bal is not None and bal.available is True
    assert bal.value == "12.34"


async def test_check_balance_openrouter_parses_remaining(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(*_a: Any, **_k: Any) -> tuple[int, Any]:
        return 200, {"data": {"limit_remaining": 5.5, "usage": 1.0}}

    monkeypatch.setattr(probes, "_probe_request", fake)
    bal = await probes.check_balance(catalog.by_id("openrouter"), {"OPENROUTER_API_KEY": "x"})
    assert bal is not None and bal.value == "5.5"


async def test_check_balance_not_configured_without_key() -> None:
    bal = await probes.check_balance(catalog.by_id("deepseek"), {})
    assert bal is not None and bal.available is False
    assert "not configured" in bal.detail
