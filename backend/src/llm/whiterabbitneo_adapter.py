"""WhiteRabbitNeo adapter — primary pentest AI, OpenAI-compatible via vLLM.
WhiteRabbitNeo V3 7B is the single source of truth for all pentest analysis.
Cloud providers (DeepSeek, OpenAI, Perplexity) serve only as report supplements.
"""

import json
import logging
import os
from typing import Any

import httpx

from src.llm.base import LLMAdapter

logger = logging.getLogger(__name__)

# Served model id, env-overridable so the adapter's fallback matches whatever the
# backing OpenAI-compatible server actually serves (laptop Ollama tag / AWS
# deployment name) even when a caller does not pass an explicit model.
WRB_DEFAULT_MODEL = (
    os.environ.get("WHITERABBITNEO_MODEL", "").strip() or "taico-ai/WhiteRabbitNeo-v3-7B"
)


def _resolve_wrb_default_max_tokens() -> int:
    """Completion-token budget for WRB calls, from settings (fail-safe to 8192).

    A too-small budget truncates the model's JSON mid-findings
    (finish_reason=="length"); 8192 gives a rich vuln_analysis room to finish.
    The adapter still clamps this to the real context window per call.
    """
    try:
        from src.core.config import settings

        configured = int(getattr(settings, "whiterabbitneo_max_tokens", 0) or 0)
        if configured > 0:
            return configured
    except (ImportError, AttributeError, TypeError, ValueError):
        pass
    return 8192


WRB_DEFAULT_MAX_TOKENS = _resolve_wrb_default_max_tokens()
WRB_DEFAULT_TEMPERATURE = 0.3
WRB_DEFAULT_TIMEOUT = 3600.0
# WhiteRabbitNeo v3 7B context window (tokens). Source of truth: the unified
# model registry (src/llm/registry.py → provider_id "local_wrb"). The adapter
# factory reads the live registry value; this default mirrors it.
WRB_DEFAULT_MAX_CONTEXT_TOKENS = 32768
# Conservative chars-per-token estimate for prompt-budget math — undershoots so
# the rendered prompt never overflows the model context window.
_CHARS_PER_TOKEN = 3
# Prompt token floor so a large ``max_tokens`` can never starve the prompt.
_MIN_PROMPT_TOKENS = 1024
# Character budget for the combined prompt at the DEFAULT context window.
# Replaces the previous blunt 8 KiB byte cut that silently dropped ~75% of the
# available WRB context on every ``call_with_usage``. Still exported for the
# admin diagnostic dashboard (``WrbDashboardOut.max_prompt_bytes``).
WRB_MAX_PROMPT_BYTES = (WRB_DEFAULT_MAX_CONTEXT_TOKENS - WRB_DEFAULT_MAX_TOKENS) * _CHARS_PER_TOKEN


def _apply_structured_output(
    payload: dict[str, Any], response_schema: dict[str, Any] | None
) -> None:
    """Add the server-appropriate structured-output field to ``payload`` (R-9.9).

    No-op when no schema is given or the configured dialect is ``"off"`` (the
    default), so pentest analysis never 400s on a server that does not support
    the chosen field until the deployment explicitly opts in.
    """
    if not response_schema:
        return
    try:
        from src.core.config import settings

        mode = getattr(settings, "llm_structured_output_mode", "off")
    except Exception:
        mode = "off"
    if mode == "json_object":
        payload["response_format"] = {"type": "json_object"}
    elif mode == "guided_json":  # vLLM guided decoding
        payload["response_format"] = {"type": "json_object"}
        payload["guided_json"] = response_schema
    elif mode == "llama_schema":  # llama.cpp server
        payload["response_format"] = {"type": "json_object", "schema": response_schema}
    # "off" / unknown → leave payload unchanged (safe default)


class WhiteRabbitNeoAdapter(LLMAdapter):
    """Primary pentest AI — all scan phases run through this adapter first.
    Falls back to cloud providers only when explicitly configured for
    report-supplement tasks (REPORT_SECTION, EXECUTIVE_SUMMARY).
    """

    def __init__(
        self,
        base_url: str = "",
        api_key: str = "",
        *,
        timeout_sec: float = WRB_DEFAULT_TIMEOUT,
        max_context_tokens: int = WRB_DEFAULT_MAX_CONTEXT_TOKENS,
        temperature: float = WRB_DEFAULT_TEMPERATURE,
        seed: int | None = None,
        disable_thinking: bool = True,
    ) -> None:
        self._base_url: str = base_url.rstrip("/") if base_url else ""
        self._api_key: str = api_key
        self._timeout_sec: float = max(10.0, float(timeout_sec))
        self._max_context_tokens: int = max(2048, int(max_context_tokens))
        #: Default sampling temperature; 0.0 → deterministic greedy decoding.
        self._temperature: float = max(0.0, float(temperature))
        #: Deterministic sampling seed forwarded to vLLM (None → server default).
        self._seed: int | None = seed if (seed is not None and seed >= 0) else None
        #: Qwen3 hybrid-thinking kill switch (applied in _build_payload).
        self._disable_thinking: bool = bool(disable_thinking)

    def _httpx_timeout(self) -> httpx.Timeout:
        return httpx.Timeout(
            connect=30.0,
            read=self._timeout_sec,
            write=self._timeout_sec,
            pool=30.0,
        )

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def is_configured(self) -> bool:
        return bool(self._base_url)

    def is_available(self) -> bool:
        return bool(self._base_url)

    def _prompt_char_budget(self, max_tokens: int) -> int:
        """Character budget for the combined prompt, derived from the context window.

        Reserves ``max_tokens`` for the completion and converts the remaining
        context tokens to characters with a conservative ratio, so prompts are
        trimmed to the REAL WRB window (registry-driven) instead of a blunt fixed
        byte cut that discarded most of the available context.
        """
        usable_tokens = max(_MIN_PROMPT_TOKENS, self._max_context_tokens - max(0, max_tokens))
        return usable_tokens * _CHARS_PER_TOKEN

    def _effective_max_tokens(self, max_tokens: int) -> int:
        """Clamp completion tokens so prompt_floor + completion never exceeds n_ctx.

        With a small server ``n_ctx`` (e.g. a gguf started with ``--ctx-size 4096``)
        a default ``max_tokens`` of 4096 leaves no room for the prompt and the
        request is rejected with HTTP 400. Reserve at least ``_MIN_PROMPT_TOKENS``
        for the prompt so the combined request always fits the window.
        """
        ceiling = max(256, self._max_context_tokens - _MIN_PROMPT_TOKENS)
        return max(1, min(int(max_tokens), ceiling))

    def _build_payload(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None,
        max_tokens: int,
        temperature: float | None,
        response_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Assemble the chat-completions payload, applying deterministic
        temperature/seed defaults so pentest analysis is reproducible.

        When ``response_schema`` is given AND a structured-output dialect is
        configured (``settings.llm_structured_output_mode``), add the
        server-appropriate structured-output field so the model is forced to emit
        schema-valid JSON (R-9.9) instead of relying on post-hoc regex parsing.
        """
        payload: dict[str, Any] = {
            "model": model or WRB_DEFAULT_MODEL,
            "messages": messages,
            "temperature": (
                self._temperature if temperature is None else max(0.0, float(temperature))
            ),
            "max_tokens": max_tokens,
        }
        if self._seed is not None:
            payload["seed"] = self._seed
        if self._disable_thinking:
            # Qwen3 hybrid-thinking kill switch: vLLM forwards
            # chat_template_kwargs into the Jinja chat template, which disables
            # the reasoning trace for thinking-capable backends (qwen3-32b-awq).
            # Opt out per-backend with disable_thinking=False (settings:
            # WHITERABBITNEO_DISABLE_THINKING) for servers lacking the kwarg.
            payload["chat_template_kwargs"] = {"enable_thinking": False}
        _apply_structured_output(payload, response_schema)
        return payload

    async def call(
        self,
        prompt: str,
        *,
        system_prompt: str | None = None,
        model: str | None = None,
        max_tokens: int = WRB_DEFAULT_MAX_TOKENS,
        temperature: float | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> str:
        if not self._base_url:
            raise RuntimeError("WhiteRabbitNeo not configured: WHITERABBITNEO_URL is empty")

        # Clamp completion + trim prompt so prompt+completion fit the real n_ctx.
        max_tokens = self._effective_max_tokens(max_tokens)
        budget = self._prompt_char_budget(max_tokens)
        system_prompt = system_prompt or ""
        if len(system_prompt) > budget // 2:
            system_prompt = system_prompt[: budget // 2]
        remaining = max(0, budget - len(system_prompt))
        if len(prompt) > remaining:
            prompt = prompt[:remaining]

        messages: list[dict[str, str]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = self._build_payload(
            messages,
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            response_schema=response_schema,
        )

        url = f"{self._base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        async with httpx.AsyncClient(timeout=self._httpx_timeout()) as client:
            resp = await client.post(url, json=payload, headers=headers)
            if resp.status_code != 200:
                body = (resp.text or "")[:2000]
                prompt_bytes = len(payload.get("messages", [{}])[-1].get("content", ""))
                logger.error(
                    "whiterabbitneo_http_error",
                    extra={
                        "event": "whiterabbitneo_http_error",
                        "status": resp.status_code,
                        "body": body,
                        "prompt_bytes": prompt_bytes,
                        "prompt_bytes_total": len(json.dumps(payload)),
                    },
                )
                raise RuntimeError(f"WhiteRabbitNeo HTTP {resp.status_code}: {body[:500]}")
            data = resp.json()

        choices = data.get("choices", [])
        if not choices:
            raise ValueError("Empty response from WhiteRabbitNeo")

        content: str = choices[0].get("message", {}).get("content", "")
        return content.strip()

    async def call_with_usage(
        self,
        prompt: str,
        *,
        system_prompt: str | None = None,
        model: str | None = None,
        max_tokens: int = WRB_DEFAULT_MAX_TOKENS,
        temperature: float | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, int]]:
        """Call and return (text, usage_dict) with token counts."""
        if not self._base_url:
            raise RuntimeError("WhiteRabbitNeo not configured: WHITERABBITNEO_URL is empty")

        # Clamp completion tokens to the real n_ctx first, then trim the prompt to
        # the remaining budget. The system prompt may take up to half the budget;
        # the user prompt takes the remainder.
        max_tokens = self._effective_max_tokens(max_tokens)
        budget = self._prompt_char_budget(max_tokens)
        system_prompt = system_prompt or ""
        if len(system_prompt) > budget // 2:
            system_prompt = system_prompt[: budget // 2]
        remaining = max(0, budget - len(system_prompt))
        if len(prompt) > remaining:
            prompt = prompt[:remaining]

        messages: list[dict[str, str]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = self._build_payload(
            messages,
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            response_schema=response_schema,
        )

        url = f"{self._base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        async with httpx.AsyncClient(timeout=self._httpx_timeout()) as client:
            resp = await client.post(url, json=payload, headers=headers)
            if resp.status_code != 200:
                body = (resp.text or "")[:2000]
                prompt_bytes = len(payload.get("messages", [{}])[-1].get("content", ""))
                logger.error(
                    "whiterabbitneo_http_error",
                    extra={
                        "event": "whiterabbitneo_http_error",
                        "status": resp.status_code,
                        "body": body,
                        "prompt_bytes": prompt_bytes,
                        "prompt_bytes_total": len(json.dumps(payload)),
                    },
                )
                raise RuntimeError(f"WhiteRabbitNeo HTTP {resp.status_code}: {body[:500]}")
            data = resp.json()

        choices = data.get("choices", [])
        if not choices:
            raise ValueError("Empty response from WhiteRabbitNeo")

        content: str = choices[0].get("message", {}).get("content", "")
        usage_raw: dict[str, Any] = data.get("usage", {})
        usage = {
            "prompt_tokens": int(usage_raw.get("prompt_tokens", 0)),
            "completion_tokens": int(usage_raw.get("completion_tokens", 0)),
            "total_tokens": int(usage_raw.get("total_tokens", 0)),
        }
        # Truncation (finish_reason == "length") is the usual cause of broken
        # JSON from a small model hitting max_tokens — surface it so operators
        # see the real cause of a downstream "invalid response" instead of
        # guessing. Not an error: the parser/fixer still gets a chance.
        if choices[0].get("finish_reason") == "length":
            logger.warning(
                "wrb_response_truncated",
                extra={
                    "event": "wrb_response_truncated",
                    "completion_tokens": usage["completion_tokens"],
                    "max_tokens": max_tokens,
                },
            )
        return content.strip(), usage

    async def health_check(self) -> dict[str, Any]:
        """Check WhiteRabbitNeo availability."""
        if not self._base_url:
            return {"status": "unconfigured"}
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(f"{self._base_url}/models")
                resp.raise_for_status()
                return {
                    "status": "available",
                    "models": len(resp.json().get("data", [])),
                }
        except Exception as exc:
            return {"status": "unavailable", "error": str(exc)}


_wrb_adapter: WhiteRabbitNeoAdapter | None = None


def _resolve_wrb_max_context() -> int:
    """Resolve WRB's context window (tokens), fail-safe.

    Priority: explicit ``WHITERABBITNEO_MAX_CONTEXT_TOKENS`` setting (so an
    operator can match the backing server's real ``n_ctx`` and stop large
    prompts overflowing → HTTP 400) → model registry ``local_wrb`` capability →
    :data:`WRB_DEFAULT_MAX_CONTEXT_TOKENS`.

    Lazily imported to keep this low-level adapter module decoupled at import
    time and avoid an import cycle.
    """
    try:
        from src.core.config import settings

        configured = int(getattr(settings, "whiterabbitneo_max_context_tokens", 0) or 0)
        if configured > 0:
            return configured
    except (ImportError, AttributeError, TypeError, ValueError):
        pass
    try:
        from src.llm.registry import ProviderRegistry

        record = ProviderRegistry().get("local_wrb")
    except (ImportError, AttributeError, TypeError, ValueError):
        return WRB_DEFAULT_MAX_CONTEXT_TOKENS
    if record is not None and record.capabilities.max_context > 0:
        return int(record.capabilities.max_context)
    return WRB_DEFAULT_MAX_CONTEXT_TOKENS


def get_whiterabbitneo_adapter() -> WhiteRabbitNeoAdapter:
    global _wrb_adapter
    if _wrb_adapter is None:
        from src.core.config import settings

        _wrb_adapter = WhiteRabbitNeoAdapter(
            base_url=settings.whiterabbitneo_url,
            api_key=settings.whiterabbitneo_api_key,
            timeout_sec=float(settings.whiterabbitneo_timeout_seconds),
            max_context_tokens=_resolve_wrb_max_context(),
            temperature=float(settings.whiterabbitneo_temperature),
            seed=int(settings.whiterabbitneo_seed),
            disable_thinking=bool(settings.whiterabbitneo_disable_thinking),
        )
    return _wrb_adapter


def reset_whiterabbitneo_adapter() -> None:
    global _wrb_adapter
    _wrb_adapter = None
