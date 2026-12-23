"""Unit tests for facade WRB-first routing logic."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from src.core.config import settings
from src.llm.facade import _CLOUD_FALLBACK_TASKS
from src.llm.task_router import LLMTask


@pytest.fixture(autouse=True)
def legacy_facade_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Legacy WRB/cloud routing tests require the unified gateway flag disabled."""
    monkeypatch.setattr(settings, "argus_unified_llm_gateway", False)


class TestCloudFallbackTasks:
    def test_report_section_is_cloud_fallback(self):
        assert LLMTask.REPORT_SECTION in _CLOUD_FALLBACK_TASKS

    def test_executive_summary_is_cloud_fallback(self):
        assert LLMTask.EXECUTIVE_SUMMARY in _CLOUD_FALLBACK_TASKS

    def test_cost_summary_is_cloud_fallback(self):
        assert LLMTask.COST_SUMMARY in _CLOUD_FALLBACK_TASKS

    def test_perplexity_osint_is_cloud_fallback(self):
        assert LLMTask.PERPLEXITY_OSINT in _CLOUD_FALLBACK_TASKS

    def test_pentest_tasks_are_not_cloud_fallback(self):
        """Pentest analysis tasks must NOT have cloud fallback.

        NOTE: ``REMEDIATION_PLAN`` is intentionally NOT here — remediation conclusions
        are a report-generation task routed to the cloud report LLM (commit 01c61f6,
        prompt E.1), not a pentest analysis task. WRB-001 still forbids cloud for the
        analysis tasks listed below.
        """
        pentest_tasks = [
            LLMTask.ORCHESTRATION,
            LLMTask.THREAT_MODELING,
            LLMTask.ZERO_DAY_ANALYSIS,
            LLMTask.EXPLOIT_GENERATION,
            LLMTask.VALIDATION_ONESHOT,
            LLMTask.DEDUP_ANALYSIS,
            LLMTask.POC_GENERATION,
        ]
        for task in pentest_tasks:
            assert task not in _CLOUD_FALLBACK_TASKS, f"{task} should NOT have cloud fallback"


class TestCallLlmUnifiedWrbRouting:
    @pytest.mark.asyncio
    async def test_wrb_configured_routes_pentest_task(self):
        """When WRB is configured, pentest tasks go to WRB directly."""
        from src.llm.facade import call_llm_unified
        from src.llm.whiterabbitneo_adapter import get_whiterabbitneo_adapter

        wrb = get_whiterabbitneo_adapter()
        orig_url = wrb._base_url
        try:
            wrb._base_url = "http://wrb:8000/v1"

            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = {
                "choices": [{"message": {"content": "{}"}}],
                "usage": {
                    "prompt_tokens": 5,
                    "completion_tokens": 2,
                    "total_tokens": 7,
                },
            }

            with patch(
                "httpx.AsyncClient.post",
                new=AsyncMock(return_value=mock_response),
            ) as mock_post:
                result = await call_llm_unified("system", "user", task=LLMTask.ORCHESTRATION)

            assert result == "{}"
            call_url = (
                mock_post.call_args[0][0]
                if mock_post.call_args[0]
                else mock_post.call_args[1].get("url", "")
            )
            assert "wrb:8000" in str(call_url) or "wrb:8000" in str(mock_post.call_args)
        finally:
            wrb._base_url = orig_url

    @pytest.mark.asyncio
    async def test_perplexity_osint_bypasses_wrb(self):
        """OSINT tasks go directly to cloud — WRB has no internet access."""
        from src.llm.facade import call_llm_unified
        from src.llm.whiterabbitneo_adapter import get_whiterabbitneo_adapter

        wrb = get_whiterabbitneo_adapter()
        orig_url = wrb._base_url
        try:
            wrb._base_url = "http://wrb:8000/v1"

            with patch(
                "src.llm.facade._call_via_task_router", new_callable=AsyncMock
            ) as mock_task_router:
                mock_task_router.return_value = "osint result"
                result = await call_llm_unified("system", "user", task=LLMTask.PERPLEXITY_OSINT)

            assert result == "osint result"
            mock_task_router.assert_called_once()
        finally:
            wrb._base_url = orig_url

    @pytest.mark.asyncio
    async def test_report_task_falls_back_to_cloud_on_wrb_failure(self):
        """Report tasks get cloud fallback when WRB fails."""
        from src.llm.facade import call_llm_unified
        from src.llm.whiterabbitneo_adapter import get_whiterabbitneo_adapter

        wrb = get_whiterabbitneo_adapter()
        orig_url = wrb._base_url
        try:
            wrb._base_url = "http://wrb:8000/v1"

            # WRB fails
            mock_fail = MagicMock()
            mock_fail.status_code = 500
            mock_fail.raise_for_status.side_effect = Exception("WRB down")

            # Cloud succeeds
            with (
                patch(
                    "httpx.AsyncClient.post",
                    new=AsyncMock(return_value=mock_fail),
                ),
                patch("src.llm.facade._call_via_task_router", new_callable=AsyncMock) as mock_cloud,
            ):
                mock_cloud.return_value = "cloud fallback result"

                result = await call_llm_unified("system", "user", task=LLMTask.REPORT_SECTION)

            assert result == "cloud fallback result"
            mock_cloud.assert_called_once()
        finally:
            wrb._base_url = orig_url

    @pytest.mark.asyncio
    async def test_pentest_task_falls_back_to_cloud_chain_on_wrb_failure(self):
        """B1 (plan §4/§5.8): WRB failure no longer fails closed — the
        analysis cloud chain (DeepSeek → Kimi → OpenRouter Qwen3) takes over."""
        from src.llm.facade import call_llm_unified
        from src.llm.whiterabbitneo_adapter import get_whiterabbitneo_adapter

        wrb = get_whiterabbitneo_adapter()
        orig_url = wrb._base_url
        try:
            wrb._base_url = "http://wrb:8000/v1"

            mock_fail = MagicMock()
            mock_fail.status_code = 500
            mock_fail.raise_for_status.side_effect = Exception("WRB down")

            with (
                patch(
                    "httpx.AsyncClient.post",
                    new=AsyncMock(return_value=mock_fail),
                ),
                patch(
                    "src.llm.facade._call_via_analysis_chain", new_callable=AsyncMock
                ) as mock_chain,
                patch(
                    "src.llm.facade._call_via_task_router", new_callable=AsyncMock
                ) as mock_task_router,
            ):
                mock_chain.return_value = "chain-out"
                result = await call_llm_unified("system", "user", task=LLMTask.ORCHESTRATION)

            assert result == "chain-out"
            mock_chain.assert_awaited_once()
            mock_task_router.assert_not_called()
        finally:
            wrb._base_url = orig_url

    @pytest.mark.asyncio
    async def test_pentest_task_fails_closed_when_chain_gated_off(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        """B1 gate: ``llm_cloud_disabled`` → WRB failure fails closed again."""
        from src.llm.facade import call_llm_unified
        from src.llm.whiterabbitneo_adapter import get_whiterabbitneo_adapter

        monkeypatch.setattr(settings, "llm_cloud_disabled", True)
        wrb = get_whiterabbitneo_adapter()
        orig_url = wrb._base_url
        try:
            wrb._base_url = "http://wrb:8000/v1"

            mock_fail = MagicMock()
            mock_fail.status_code = 500
            mock_fail.raise_for_status.side_effect = Exception("WRB down")

            with (
                patch(
                    "httpx.AsyncClient.post",
                    new=AsyncMock(return_value=mock_fail),
                ),
                pytest.raises(RuntimeError, match="Cloud chain is not permitted"),
            ):
                await call_llm_unified("system", "user", task=LLMTask.ORCHESTRATION)
        finally:
            wrb._base_url = orig_url

    @pytest.mark.asyncio
    async def test_pentest_task_uses_cloud_chain_when_wrb_not_configured(self):
        """B1: unconfigured WRB → pentest analysis walks the cloud chain.

        NEW-ROUTING-01 history: an unconfigured WRB once failed closed (WRB-001).
        Plan §4/§5.8 lifts that: the chain takes over; the legacy task-router
        cloud path stays out of it (chain-only accounting).
        """
        from src.llm.facade import call_llm_unified
        from src.llm.whiterabbitneo_adapter import get_whiterabbitneo_adapter

        wrb = get_whiterabbitneo_adapter()
        orig_url = wrb._base_url
        try:
            wrb._base_url = ""  # not configured

            with (
                patch(
                    "src.llm.facade._call_via_analysis_chain", new_callable=AsyncMock
                ) as mock_chain,
                patch(
                    "src.llm.facade._call_via_task_router", new_callable=AsyncMock
                ) as mock_task_router,
            ):
                mock_chain.return_value = "chain-out"
                result = await call_llm_unified("system", "user", task=LLMTask.ORCHESTRATION)

            assert result == "chain-out"
            mock_chain.assert_awaited_once()
            mock_task_router.assert_not_called()
        finally:
            wrb._base_url = orig_url

    @pytest.mark.asyncio
    async def test_report_task_uses_cloud_when_wrb_not_configured(self):
        """WRB not configured → report supplements may still use cloud."""
        from src.llm.facade import call_llm_unified
        from src.llm.whiterabbitneo_adapter import get_whiterabbitneo_adapter

        wrb = get_whiterabbitneo_adapter()
        orig_url = wrb._base_url
        try:
            wrb._base_url = ""  # not configured

            with patch(
                "src.llm.facade._call_via_task_router", new_callable=AsyncMock
            ) as mock_cloud:
                mock_cloud.return_value = "cloud report"
                result = await call_llm_unified("system", "user", task=LLMTask.REPORT_SECTION)

            assert result == "cloud report"
            mock_cloud.assert_called_once()
        finally:
            wrb._base_url = orig_url


class TestTokenCounting:
    def test_tiktoken_encoding(self):
        from src.llm.facade import _count_tokens_tiktoken

        count = _count_tokens_tiktoken("Hello, world!")
        assert count > 0
        assert isinstance(count, int)

    def test_tiktoken_encoding_cached(self):
        from src.llm.facade import _count_tokens_tiktoken, _tiktoken_enc

        _count_tokens_tiktoken("first call")
        enc1 = _tiktoken_enc
        _count_tokens_tiktoken("second call")
        assert _tiktoken_enc is enc1  # cached


class TestAnalysisCloudChainGate:
    """B1 gate semantics for ``_analysis_cloud_chain_allowed`` (plan §5.8)."""

    def test_production_is_allowed(self, monkeypatch: pytest.MonkeyPatch):
        from src.llm import facade

        monkeypatch.setattr(settings, "llm_cloud_disabled", False)
        assert facade._analysis_cloud_chain_allowed(None, None) is True

    def test_llm_cloud_disabled_blocks_everywhere(self, monkeypatch: pytest.MonkeyPatch):
        from src.llm import facade

        monkeypatch.setattr(settings, "llm_cloud_disabled", True)
        assert facade._analysis_cloud_chain_allowed(None, None) is False
        assert facade._analysis_cloud_chain_allowed("lab_unrestricted", None) is False

    def test_lab_unrestricted_scan_option_override(self, monkeypatch: pytest.MonkeyPatch):
        from src.llm import facade

        monkeypatch.setattr(settings, "llm_cloud_disabled", False)
        assert (
            facade._analysis_cloud_chain_allowed("lab_unrestricted", {"lab_cloud_allowed": False})
            is False
        )
        assert (
            facade._analysis_cloud_chain_allowed("lab_unrestricted", {"lab_cloud_allowed": True})
            is True
        )

    def test_lab_unrestricted_falls_back_to_settings(self, monkeypatch: pytest.MonkeyPatch):
        from src.llm import facade

        monkeypatch.setattr(settings, "llm_cloud_disabled", False)
        monkeypatch.setattr(settings, "lab_cloud_allowed", False)
        assert facade._analysis_cloud_chain_allowed("lab_unrestricted", None) is False
        monkeypatch.setattr(settings, "lab_cloud_allowed", True)
        assert facade._analysis_cloud_chain_allowed("lab_unrestricted", None) is True
