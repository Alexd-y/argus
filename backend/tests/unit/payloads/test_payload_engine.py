"""§8.1 payload engine — gating, context hashing, parsing, cache, soft-degrade."""

from __future__ import annotations

import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from src.core.config import settings
from src.payloads.payload_engine import (
    GeneratedPayload,
    PayloadEngineRequest,
    _parse_batch,
    compute_context_hash,
    generate_payload_batch,
)

_TENANT = str(uuid.uuid4())


def _req(**over: object) -> PayloadEngineRequest:
    base: dict[str, object] = {
        "vuln_class": "sqli",
        "cwe_ids": [89],
        "scan_id": None,
        "tenant_id": None,
        "target_context": {"url": "http://t/login"},
        "attempt_history": [],
        "max_payloads": 4,
    }
    base.update(over)
    return PayloadEngineRequest(**base)  # type: ignore[arg-type]


def _session_mock(execute_return: object) -> MagicMock:
    sess = MagicMock()
    sess.execute = AsyncMock(
        return_value=MagicMock(first=lambda: execute_return)  # type: ignore[arg-type]
    )
    sess.add = MagicMock()
    sess.commit = AsyncMock()
    return sess


def _factory_mock(sess: MagicMock) -> MagicMock:
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=sess)
    cm.__aexit__ = AsyncMock(return_value=False)
    return MagicMock(return_value=cm)


class TestContextHash:
    def test_stable_and_cwe_order_insensitive(self) -> None:
        h1 = compute_context_hash(_req(cwe_ids=[89, 79]))
        h2 = compute_context_hash(_req(cwe_ids=[79, 89]))
        assert h1 == h2

    def test_context_change_changes_hash(self) -> None:
        assert compute_context_hash(_req()) != compute_context_hash(
            _req(target_context={"url": "http://t/other"})
        )

    def test_attempt_history_changes_hash(self) -> None:
        assert compute_context_hash(_req()) != compute_context_hash(
            _req(attempt_history=[{"payload": "x", "status": 200}])
        )


class TestParseBatch:
    def test_plain_json(self) -> None:
        text = (
            '{"payloads": [{"payload": "a", "kind": "base"},'
            ' {"payload": "b", "kind": "bypass", "rationale": "r"}]}'
        )
        out = _parse_batch(text, 4)
        assert [p.payload for p in out] == ["a", "b"]
        assert out[1].kind == "bypass"
        assert out[1].rationale == "r"

    def test_fenced_and_prose_tolerated(self) -> None:
        text = 'Here you go:\n```json\n{"payloads": [{"payload": "x"}]}\n```\nDone.'
        out = _parse_batch(text, 4)
        assert [p.payload for p in out] == ["x"]

    def test_dedupe_and_cap(self) -> None:
        text = (
            '{"payloads": ['
            + ",".join(f'{{"payload": "p{i % 2}"}}' for i in range(6))
            + "]}"
        )
        out = _parse_batch(text, 2)
        assert [p.payload for p in out] == ["p0", "p1"]

    def test_length_and_garbage_filters(self) -> None:
        text = (
            '{"payloads": [{"payload": "' + "x" * 3000 + '"}, {"payload": ""}, 42]}'
        )
        assert _parse_batch(text, 4) == []
        assert _parse_batch("no json at all", 4) == []
        assert _parse_batch("", 4) == []

    def test_kind_normalization(self) -> None:
        out = _parse_batch('{"payloads": [{"payload": "a", "kind": "weird"}]}', 4)
        assert out[0].kind == "base"


class TestGeneratePayloadBatch:
    @pytest.mark.asyncio
    async def test_gate_off_skips_llm(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(settings, "argus_payload_engine_enabled", False)
        with patch("src.llm.facade.call_llm_unified", new_callable=AsyncMock) as m:
            assert await generate_payload_batch(_req()) == []
            m.assert_not_called()

    @pytest.mark.asyncio
    async def test_llm_success_without_tenant_skips_cache(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(settings, "argus_payload_engine_enabled", True)
        with (
            patch(
                "src.llm.facade.call_llm_unified",
                new=AsyncMock(return_value='{"payloads": [{"payload": "x"}]}'),
            ) as m,
            patch("src.payloads.payload_engine.async_session_factory") as sf,
        ):
            out = await generate_payload_batch(_req())
        assert [p.payload for p in out] == ["x"]
        assert m.call_args.kwargs["local_first"] is True
        sf.assert_not_called()

    @pytest.mark.asyncio
    async def test_cache_hit_skips_llm(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(settings, "argus_payload_engine_enabled", True)
        stored = [{"payload": "cached", "kind": "base", "rationale": ""}]
        sess = _session_mock((stored,))
        with (
            patch("src.payloads.payload_engine.async_session_factory", _factory_mock(sess)),
            patch("src.payloads.payload_engine.set_session_tenant", new=AsyncMock()),
            patch("src.llm.facade.call_llm_unified", new_callable=AsyncMock) as m,
        ):
            out = await generate_payload_batch(_req(tenant_id=_TENANT))
        assert [p.payload for p in out] == ["cached"]
        m.assert_not_called()

    @pytest.mark.asyncio
    async def test_cache_miss_stores_audit_row(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(settings, "argus_payload_engine_enabled", True)
        sess = _session_mock(None)  # lookup miss
        with (
            patch("src.payloads.payload_engine.async_session_factory", _factory_mock(sess)),
            patch("src.payloads.payload_engine.set_session_tenant", new=AsyncMock()),
            patch(
                "src.llm.facade.call_llm_unified",
                new=AsyncMock(return_value='{"payloads": [{"payload": "gen"}]}'),
            ),
        ):
            out = await generate_payload_batch(
                _req(tenant_id=_TENANT, scan_id=str(uuid.uuid4()))
            )
        assert [p.payload for p in out] == ["gen"]
        sess.add.assert_called_once()
        sess.commit.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_llm_failure_degrades_to_empty(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(settings, "argus_payload_engine_enabled", True)
        with patch(
            "src.llm.facade.call_llm_unified",
            new=AsyncMock(side_effect=RuntimeError("wrb down")),
        ):
            assert await generate_payload_batch(_req()) == []

    @pytest.mark.asyncio
    async def test_garbage_llm_reply_degrades_to_empty(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(settings, "argus_payload_engine_enabled", True)
        with patch(
            "src.llm.facade.call_llm_unified",
            new=AsyncMock(return_value="totally not json"),
        ):
            assert await generate_payload_batch(_req()) == []


def test_generated_payload_round_trip() -> None:
    p = GeneratedPayload(payload="x", kind="bypass", rationale="r")
    assert GeneratedPayload.model_validate(p.model_dump()) == p
