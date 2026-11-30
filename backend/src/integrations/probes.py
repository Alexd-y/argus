"""Live connection + balance probes for admin /admin/system integrations.

Each probe makes ONE cheap authenticated request. All HTTP goes through
:func:`_probe_request` (the single I/O seam monkeypatched in tests). Secrets are
never placed in ``detail`` strings or logs. Short timeouts; fail-soft.

Status vocabulary: ``ok`` | ``auth_failed`` | ``unreachable`` | ``not_configured``
| ``unsupported`` | ``error``.
"""
from __future__ import annotations

import ipaddress
import logging
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from src.integrations.catalog import ResourceSpec

logger = logging.getLogger(__name__)

_TIMEOUT = 8.0

# Cloud metadata / link-local endpoints that must never receive a stored secret,
# even though a local-model base URL may legitimately be on a private network.
_BLOCKED_HOSTS = frozenset(
    {"169.254.169.254", "metadata.google.internal", "metadata", "100.100.100.200"}
)


def _is_blocked_probe_url(url: str) -> bool:
    """True if ``url`` must not be probed (bad scheme / metadata / link-local)."""
    try:
        parsed = urlparse(url)
    except Exception:
        return True
    if parsed.scheme not in ("http", "https"):
        return True
    host = (parsed.hostname or "").lower()
    if not host or host in _BLOCKED_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # a hostname (e.g. docker DNS) — allowed for local models
    return bool(ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


@dataclass(frozen=True)
class ProbeResult:
    ok: bool
    status: str
    detail: str
    latency_ms: int | None = None


@dataclass(frozen=True)
class BalanceResult:
    available: bool
    label: str
    value: str
    detail: str = ""


# OpenAI-compatible hosted base URLs (for the generic /models probe).
_LLM_BASE: dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "kimi": "https://api.moonshot.cn/v1",
    "nvidia": "https://integrate.api.nvidia.com/v1",
}


async def _probe_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    auth: tuple[str, str] | None = None,
) -> tuple[int, Any]:
    """Single HTTP seam — returns ``(status_code, json_or_text)``. Monkeypatched in tests."""
    import httpx

    # Redirects are OFF: a provider that 3xx-redirects an auth probe to another
    # host could be used to bounce a stored secret to an attacker (SSRF/exfil).
    async with httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=False) as client:
        resp = await client.request(
            method, url, headers=headers, params=params, json=json_body, auth=auth
        )
        try:
            return resp.status_code, resp.json()
        except Exception:
            return resp.status_code, resp.text


def _status_from_code(code: int) -> tuple[bool, str]:
    if 200 <= code < 300:
        return True, "ok"
    if code in (401, 403):
        return False, "auth_failed"
    if code == 429:
        return False, "rate_limited"
    return False, "error"


async def _simple(method: str, url: str, **kw: Any) -> ProbeResult:
    started = time.monotonic()
    try:
        code, _body = await _probe_request(method, url, **kw)
    except Exception as exc:
        return ProbeResult(False, "unreachable", exc.__class__.__name__)
    ok, status = _status_from_code(code)
    latency = int((time.monotonic() - started) * 1000)
    return ProbeResult(ok, status, f"HTTP {code}", latency)


# --------------------------------------------------------------------------- #
# Connection tests                                                            #
# --------------------------------------------------------------------------- #
async def _test_openai_compatible(spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    base = _LLM_BASE.get(spec.id, "")
    key = _first_secret(spec, creds)
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple("GET", f"{base}/models", headers={"Authorization": f"Bearer {key}"})


async def _test_openai_compatible_url(spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    base = (creds.get(spec.fields[0].env_name) or "").rstrip("/")
    if not base:
        return ProbeResult(False, "not_configured", "no base url")
    if _is_blocked_probe_url(base):
        # Never send a stored key to a metadata / link-local / non-http target.
        return ProbeResult(False, "blocked", "base url host not allowed")
    key = _first_secret(spec, creds)
    headers = {"Authorization": f"Bearer {key}"} if key else None
    return await _simple("GET", f"{base}/models", headers=headers)


async def _test_openrouter_key(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("OPENROUTER_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple(
        "GET", "https://openrouter.ai/api/v1/key", headers={"Authorization": f"Bearer {key}"}
    )


async def _test_gemini(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("GOOGLE_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple(
        "GET", "https://generativelanguage.googleapis.com/v1beta/models", params={"key": key}
    )


async def _test_anthropic(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("ANTHROPIC_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple(
        "GET",
        "https://api.anthropic.com/v1/models",
        headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
    )


async def _test_perplexity(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("PERPLEXITY_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    # No /models endpoint; a 1-token completion is the cheapest reachable auth check.
    return await _simple(
        "POST",
        "https://api.perplexity.ai/chat/completions",
        headers={"Authorization": f"Bearer {key}"},
        json_body={"model": "sonar", "messages": [{"role": "user", "content": "ping"}],
                   "max_tokens": 1},
    )


async def _test_shodan(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("SHODAN_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple("GET", "https://api.shodan.io/api-info", params={"key": key})


async def _test_virustotal(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("VIRUSTOTAL_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple(
        "GET", f"https://www.virustotal.com/api/v3/users/{key}", headers={"x-apikey": key}
    )


async def _test_securitytrails(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("SECURITYTRAILS_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple("GET", "https://api.securitytrails.com/v1/ping", headers={"APIKEY": key})


async def _test_github(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("GITHUB_TOKEN")
    if not key:
        return ProbeResult(False, "not_configured", "no token")
    return await _simple(
        "GET", "https://api.github.com/rate_limit",
        headers={"Authorization": f"Bearer {key}", "X-GitHub-Api-Version": "2022-11-28"},
    )


async def _test_censys(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    uid = creds.get("CENSYS_API_KEY")
    secret = creds.get("CENSYS_API_SECRET")
    if not uid or not secret:
        return ProbeResult(False, "not_configured", "need API id + secret")
    return await _simple("GET", "https://search.censys.io/api/v2/account", auth=(uid, secret))


async def _test_abuseipdb(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("ABUSEIPDB_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple(
        "GET", "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": "1.1.1.1", "maxAgeInDays": 90},
    )


async def _test_greynoise(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("GREYNOISE_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple(
        "GET", "https://api.greynoise.io/v3/community/8.8.8.8", headers={"key": key}
    )


async def _test_otx(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("OTX_API_KEY")
    if not key:
        return ProbeResult(False, "not_configured", "no api key")
    return await _simple(
        "GET", "https://otx.alienvault.com/api/v1/user/me", headers={"X-OTX-API-KEY": key}
    )


async def _test_nvd(_spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    key = creds.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else None
    return await _simple(
        "GET", "https://services.nvd.nist.gov/rest/json/cves/2.0",
        headers=headers, params={"resultsPerPage": 1},
    )


_TEST_DISPATCH = {
    "openai_compatible": _test_openai_compatible,
    "openai_compatible_url": _test_openai_compatible_url,
    "openrouter_key": _test_openrouter_key,
    "gemini": _test_gemini,
    "anthropic": _test_anthropic,
    "perplexity": _test_perplexity,
    "shodan": _test_shodan,
    "virustotal": _test_virustotal,
    "securitytrails": _test_securitytrails,
    "github": _test_github,
    "censys": _test_censys,
    "abuseipdb": _test_abuseipdb,
    "greynoise": _test_greynoise,
    "otx": _test_otx,
    "nvd": _test_nvd,
}


async def test_connection(spec: ResourceSpec, creds: dict[str, str]) -> ProbeResult:
    """Run the live connection probe for ``spec`` with resolved ``creds``."""
    if spec.test is None:
        return ProbeResult(False, "unsupported", "no live test for this resource")
    probe = _TEST_DISPATCH.get(spec.test)
    if probe is None:
        return ProbeResult(False, "unsupported", f"unknown probe {spec.test}")
    try:
        return await probe(spec, creds)
    except Exception as exc:
        logger.warning(
            "integration_probe_failed",
            extra={"event": "argus.integrations.probe.failed", "resource": spec.id,
                   "error_type": exc.__class__.__name__},
        )
        return ProbeResult(False, "error", exc.__class__.__name__)


# --------------------------------------------------------------------------- #
# Balance / limit checks                                                      #
# --------------------------------------------------------------------------- #
async def _bal_deepseek(creds: dict[str, str]) -> BalanceResult:
    key = creds.get("DEEPSEEK_API_KEY")
    code, body = await _probe_request(
        "GET", "https://api.deepseek.com/user/balance",
        headers={"Authorization": f"Bearer {key}"},
    )
    if isinstance(body, dict):
        infos = body.get("balance_infos") or []
        if infos:
            info = infos[0]
            return BalanceResult(True, f"balance ({info.get('currency', '')})",
                                 str(info.get("total_balance", "?")))
    return BalanceResult(False, "balance", "?", f"HTTP {code}")


async def _bal_openrouter(creds: dict[str, str]) -> BalanceResult:
    key = creds.get("OPENROUTER_API_KEY")
    code, body = await _probe_request(
        "GET", "https://openrouter.ai/api/v1/key", headers={"Authorization": f"Bearer {key}"}
    )
    data = body.get("data") if isinstance(body, dict) else None
    if isinstance(data, dict):
        remaining = data.get("limit_remaining")
        val = "unlimited" if remaining is None else str(remaining)
        return BalanceResult(True, "credits remaining", val,
                             f"usage={data.get('usage')}")
    return BalanceResult(False, "credits", "?", f"HTTP {code}")


async def _bal_kimi(creds: dict[str, str]) -> BalanceResult:
    key = creds.get("KIMI_API_KEY")
    code, body = await _probe_request(
        "GET", "https://api.moonshot.cn/v1/users/me/balance",
        headers={"Authorization": f"Bearer {key}"},
    )
    data = body.get("data") if isinstance(body, dict) else None
    if isinstance(data, dict):
        return BalanceResult(True, "available balance",
                             str(data.get("available_balance", "?")))
    return BalanceResult(False, "balance", "?", f"HTTP {code}")


async def _bal_shodan(creds: dict[str, str]) -> BalanceResult:
    key = creds.get("SHODAN_API_KEY")
    code, body = await _probe_request(
        "GET", "https://api.shodan.io/api-info", params={"key": key}
    )
    if isinstance(body, dict) and "query_credits" in body:
        return BalanceResult(True, "query / scan credits",
                             f"{body.get('query_credits')} / {body.get('scan_credits')}",
                             f"plan={body.get('plan')}")
    return BalanceResult(False, "credits", "?", f"HTTP {code}")


async def _bal_virustotal(creds: dict[str, str]) -> BalanceResult:
    key = creds.get("VIRUSTOTAL_API_KEY")
    code, body = await _probe_request(
        "GET", f"https://www.virustotal.com/api/v3/users/{key}", headers={"x-apikey": key}
    )
    quotas = (((body or {}).get("data") or {}).get("attributes") or {}).get("quotas") \
        if isinstance(body, dict) else None
    if isinstance(quotas, dict):
        daily = quotas.get("api_requests_daily") or {}
        return BalanceResult(True, "daily API quota",
                             f"{daily.get('used', '?')}/{daily.get('allowed', '?')}")
    return BalanceResult(False, "quota", "?", f"HTTP {code}")


async def _bal_securitytrails(creds: dict[str, str]) -> BalanceResult:
    key = creds.get("SECURITYTRAILS_API_KEY")
    code, body = await _probe_request(
        "GET", "https://api.securitytrails.com/v1/account/usage", headers={"APIKEY": key}
    )
    if isinstance(body, dict) and "allowed_monthly_usage" in body:
        return BalanceResult(True, "monthly usage",
                             f"{body.get('current_monthly_usage', '?')}/"
                             f"{body.get('allowed_monthly_usage', '?')}")
    return BalanceResult(False, "usage", "?", f"HTTP {code}")


async def _bal_github(creds: dict[str, str]) -> BalanceResult:
    key = creds.get("GITHUB_TOKEN")
    code, body = await _probe_request(
        "GET", "https://api.github.com/rate_limit",
        headers={"Authorization": f"Bearer {key}", "X-GitHub-Api-Version": "2022-11-28"},
    )
    rate = (body or {}).get("rate") if isinstance(body, dict) else None
    if isinstance(rate, dict):
        return BalanceResult(True, "API rate limit",
                             f"{rate.get('remaining', '?')}/{rate.get('limit', '?')}")
    return BalanceResult(False, "rate limit", "?", f"HTTP {code}")


async def _bal_censys(creds: dict[str, str]) -> BalanceResult:
    uid, secret = creds.get("CENSYS_API_KEY"), creds.get("CENSYS_API_SECRET")
    code, body = await _probe_request(
        "GET", "https://search.censys.io/api/v2/account", auth=(uid or "", secret or "")
    )
    quota = (body or {}).get("quota") if isinstance(body, dict) else None
    if isinstance(quota, dict):
        return BalanceResult(True, "query quota",
                             f"{quota.get('used', '?')}/{quota.get('allowance', '?')}")
    return BalanceResult(False, "quota", "?", f"HTTP {code}")


async def _bal_abuseipdb(_creds: dict[str, str]) -> BalanceResult:
    # AbuseIPDB reports quota in response headers, not the JSON seam we capture here.
    return BalanceResult(False, "quota", "?", "quota is in response headers (see provider dashboard)")


_BALANCE_DISPATCH = {
    "deepseek_balance": _bal_deepseek,
    "openrouter_balance": _bal_openrouter,
    "kimi_balance": _bal_kimi,
    "shodan_credits": _bal_shodan,
    "virustotal_quota": _bal_virustotal,
    "securitytrails_usage": _bal_securitytrails,
    "github_ratelimit": _bal_github,
    "censys_quota": _bal_censys,
    "abuseipdb_quota": _bal_abuseipdb,
}


async def check_balance(spec: ResourceSpec, creds: dict[str, str]) -> BalanceResult | None:
    """Run the balance/limit probe for ``spec``; ``None`` if the resource has none."""
    if spec.balance is None:
        return None
    probe = _BALANCE_DISPATCH.get(spec.balance)
    if probe is None:
        return None
    if not _first_secret(spec, creds) and not creds.get("CENSYS_API_SECRET"):
        return BalanceResult(False, "balance", "?", "not configured")
    try:
        return await probe(creds)
    except Exception as exc:
        return BalanceResult(False, "balance", "?", exc.__class__.__name__)


def _first_secret(spec: ResourceSpec, creds: dict[str, str]) -> str | None:
    for f in spec.fields:
        if f.secret and creds.get(f.env_name):
            return creds[f.env_name]
    return None


__all__ = ["BalanceResult", "ProbeResult", "check_balance", "test_connection"]
