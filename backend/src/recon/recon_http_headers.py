"""HTTP security headers collector — runs during recon phase (ARGUS-002)."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
from datetime import UTC, datetime
from typing import Any

import httpx
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

_USER_AGENT = "ARGUS-Scanner/1.0 (recon; +https://github.com/argus)"
_REQUEST_TIMEOUT = 15.0


class HeaderFinding(BaseModel):
    """Individual header analysis result."""

    header: str
    present: bool
    value: str | None = None
    compliant: bool = False
    recommendation: str = ""
    severity: str = "info"


class SecurityHeadersResult(BaseModel):
    """Complete security headers analysis."""

    target: str
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    status_code: int | None = None
    server: str | None = None
    x_powered_by: str | None = None
    headers_found: dict[str, str] = Field(default_factory=dict)
    headers_missing: list[HeaderFinding] = Field(default_factory=list)
    headers_present: list[HeaderFinding] = Field(default_factory=list)
    all_response_headers: dict[str, str] = Field(default_factory=dict)
    per_endpoint_headers: dict[str, dict[str, str]] = Field(default_factory=dict)
    total_endpoints_scanned: int = 0
    score: int = 0
    findings: list[HeaderFinding] = Field(default_factory=list)
    error: str | None = None


# ── header spec registry ──────────────────────────────────────────────────────

_CRITICAL_PENALTY = 15
_IMPORTANT_PENALTY = 8
_RECOMMENDED_PENALTY = 5
_INFO_PENALTY = 2
_DISCLOSURE_PENALTY = 5


class _HeaderSpec:
    __slots__ = ("check", "name", "penalty", "recommended_value", "severity")

    def __init__(
        self,
        name: str,
        *,
        severity: str,
        penalty: int,
        recommended_value: str,
        check: Any | None = None,
    ) -> None:
        self.name = name
        self.severity = severity
        self.penalty = penalty
        self.recommended_value = recommended_value
        self.check = check


def _check_hsts(value: str) -> bool:
    v = value.lower()
    return "max-age=" in v and int(_extract_max_age(v)) >= 31536000


def _extract_max_age(hsts_value: str) -> str:
    for part in hsts_value.split(";"):
        p = part.strip()
        if p.startswith("max-age="):
            digits = p[len("max-age=") :].strip()
            return digits if digits.isdigit() else "0"
    return "0"


def _check_csp(value: str) -> bool:
    return "default-src" in value.lower() or "script-src" in value.lower()


def _check_nosniff(value: str) -> bool:
    return value.strip().lower() == "nosniff"


def _check_xfo(value: str) -> bool:
    return value.strip().upper() in ("DENY", "SAMEORIGIN")


def _check_xxss(value: str) -> bool:
    return value.strip() == "0"


def _check_referrer(value: str) -> bool:
    safe = {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
    return value.strip().lower() in safe


def _check_non_empty(value: str) -> bool:
    return bool(value.strip())


def _check_cache_no_store(value: str) -> bool:
    return "no-store" in value.lower()


def _check_pragma(value: str) -> bool:
    return "no-cache" in value.lower()


def _check_xpcdp(value: str) -> bool:
    return value.strip().lower() == "none"


_HEADER_SPECS: list[_HeaderSpec] = [
    _HeaderSpec(
        "strict-transport-security",
        severity="medium",
        penalty=_CRITICAL_PENALTY,
        recommended_value="max-age=31536000; includeSubDomains",
        check=_check_hsts,
    ),
    _HeaderSpec(
        "content-security-policy",
        severity="medium",
        penalty=_CRITICAL_PENALTY,
        recommended_value="default-src 'self'",
        check=_check_csp,
    ),
    _HeaderSpec(
        "x-content-type-options",
        severity="low",
        penalty=_IMPORTANT_PENALTY,
        recommended_value="nosniff",
        check=_check_nosniff,
    ),
    _HeaderSpec(
        "x-frame-options",
        severity="low",
        penalty=_IMPORTANT_PENALTY,
        recommended_value="DENY or SAMEORIGIN",
        check=_check_xfo,
    ),
    _HeaderSpec(
        "x-xss-protection",
        severity="info",
        penalty=_INFO_PENALTY,
        recommended_value="0 (deprecated; rely on CSP)",
        check=_check_xxss,
    ),
    _HeaderSpec(
        "referrer-policy",
        severity="low",
        penalty=_IMPORTANT_PENALTY,
        recommended_value="strict-origin-when-cross-origin",
        check=_check_referrer,
    ),
    _HeaderSpec(
        "permissions-policy",
        severity="low",
        penalty=_IMPORTANT_PENALTY,
        recommended_value="Restrictive policy (e.g. camera=(), microphone=())",
        check=_check_non_empty,
    ),
    _HeaderSpec(
        "cross-origin-opener-policy",
        severity="low",
        penalty=_RECOMMENDED_PENALTY,
        recommended_value="same-origin",
        check=lambda v: v.strip().lower() == "same-origin",
    ),
    _HeaderSpec(
        "cross-origin-resource-policy",
        severity="low",
        penalty=_RECOMMENDED_PENALTY,
        recommended_value="same-origin",
        check=lambda v: v.strip().lower() == "same-origin",
    ),
    _HeaderSpec(
        "cross-origin-embedder-policy",
        severity="low",
        penalty=_RECOMMENDED_PENALTY,
        recommended_value="require-corp",
        check=lambda v: v.strip().lower() == "require-corp",
    ),
    _HeaderSpec(
        "cache-control",
        severity="info",
        penalty=_INFO_PENALTY,
        recommended_value="no-store for sensitive pages",
        check=_check_cache_no_store,
    ),
    _HeaderSpec(
        "pragma",
        severity="info",
        penalty=_INFO_PENALTY,
        recommended_value="no-cache",
        check=_check_pragma,
    ),
    _HeaderSpec(
        "x-permitted-cross-domain-policies",
        severity="info",
        penalty=_INFO_PENALTY,
        recommended_value="none",
        check=_check_xpcdp,
    ),
    _HeaderSpec(
        "feature-policy",
        severity="info",
        penalty=_INFO_PENALTY,
        recommended_value="Deprecated — use Permissions-Policy instead",
        check=_check_non_empty,
    ),
]

_DISCLOSURE_HEADERS: dict[str, str] = {
    "server": "Server header reveals software/version — consider removing or masking",
    "x-powered-by": "X-Powered-By reveals framework — remove in production",
    "x-aspnet-version": "X-AspNet-Version reveals .NET version — remove in production",
}

_VERSION_CHARS = set("0123456789./")


def _reveals_version(value: str) -> bool:
    """True when the header value appears to contain a version number."""
    return bool(value) and any(ch in _VERSION_CHARS for ch in value)


# ── analysis helpers ──────────────────────────────────────────────────────────


def _analyze_headers(
    response_headers: dict[str, str],
) -> tuple[list[HeaderFinding], int]:
    """Analyze response headers against spec registry. Returns (findings, score)."""
    lower_map: dict[str, str] = {k.lower(): v for k, v in response_headers.items()}
    findings: list[HeaderFinding] = []
    score = 100

    for spec in _HEADER_SPECS:
        value = lower_map.get(spec.name)
        if value is None:
            findings.append(
                HeaderFinding(
                    header=spec.name,
                    present=False,
                    compliant=False,
                    recommendation=f"Add header: {spec.recommended_value}",
                    severity=spec.severity,
                )
            )
            score -= spec.penalty
        else:
            compliant = bool(spec.check(value)) if spec.check else True
            findings.append(
                HeaderFinding(
                    header=spec.name,
                    present=True,
                    value=value[:4096],
                    compliant=compliant,
                    recommendation="" if compliant else f"Recommended: {spec.recommended_value}",
                    severity="info" if compliant else spec.severity,
                )
            )

    for hdr_name, recommendation in _DISCLOSURE_HEADERS.items():
        value = lower_map.get(hdr_name)
        if value and _reveals_version(value):
            findings.append(
                HeaderFinding(
                    header=hdr_name,
                    present=True,
                    value=value[:512],
                    compliant=False,
                    recommendation=recommendation,
                    severity="low",
                )
            )
            score -= _DISCLOSURE_PENALTY

    return findings, max(0, score)


def _ensure_https_url(target: str) -> str:
    t = target.strip()
    if not t:
        return ""
    if t.startswith(("http://", "https://")):
        return t
    return f"https://{t}"


# ── SSRF guard (outbound recon probes) ─────────────────────────────────────────
# A recon-discovered host is attacker-influenced data: a target may point one of
# its own subdomains at a private, loopback, link-local or cloud-metadata address
# (e.g. 169.254.169.254) so an in-process probe from the scanner reaches internal
# services or leaks cloud IMDS credentials into the report. Every outbound probe
# that opts into the guard resolves the host first and refuses any address that is
# not a globally-routable public unicast IP — enforced again on each redirect hop.


_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


def _addrs_to_check(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """The address itself plus any IPv4 it embeds (IPv4-mapped / 6to4 / NAT64).

    An attacker can smuggle a private IPv4 past an IPv6 check by wrapping it — so
    every embedded form is extracted and judged too, not just the outer address.
    """
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        for embedded in (ip.ipv4_mapped, ip.sixtofour):
            if embedded is not None:
                out.append(embedded)
        if ip in _NAT64_NET:
            out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return out


def _ip_is_public(ip_text: str) -> bool:
    """True only for a globally-routable public unicast address.

    Uses ``is_global`` as an *allowlist* (not a denylist) — so private, loopback,
    link-local (incl. cloud IMDS ``169.254.169.254``), reserved, CGNAT
    (``100.64.0.0/10``), TEST-NET and benchmarking ranges are all rejected by
    construction. Multicast / unspecified are denied explicitly as belt-and-
    suspenders, and any IPv4 embedded in an IPv6 address (mapped / 6to4 / NAT64)
    must pass the same bar.
    """
    try:
        ip = ipaddress.ip_address((ip_text or "").strip())
    except ValueError:
        return False
    for candidate in _addrs_to_check(ip):
        if not candidate.is_global:
            return False
        if candidate.is_multicast or candidate.is_unspecified:
            return False
    return True


def _resolve_host_addresses(host: str) -> list[str]:
    """Resolve *host* to every A/AAAA address (empty list on failure).

    An IP literal is returned as-is (no DNS lookup). Blocking ``getaddrinfo`` is
    the caller's concern — wrap in ``asyncio.to_thread`` on the async path.
    """
    h = (host or "").strip().strip("[]")
    if not h:
        return []
    try:
        ipaddress.ip_address(h)
        return [h]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return []
    return [str(sa[0]) for *_meta, sa in infos if sa and sa[0]]


def _host_is_public(host: str) -> bool:
    """SSRF gate: True only if *host* resolves to ≥1 address and ALL are public.

    Fails closed — an unresolvable host or a single non-public address rejects the
    whole host (a mixed public/private resolution could otherwise be rebound).
    """
    addrs = _resolve_host_addresses(host)
    if not addrs:
        return False
    return all(_ip_is_public(a) for a in addrs)


class _PublicIpOnlyTransport(httpx.AsyncHTTPTransport):
    """httpx transport that refuses any request whose host does not resolve
    exclusively to public IPs, then **pins** the connection to a validated IP.

    Resolving once and connecting to that exact IP closes the DNS-rebinding /
    TOCTOU window: a low-TTL flip between our check and the socket connect cannot
    swap in an internal address, because httpcore connects to the literal IP we
    wrote into the URL (no second lookup). The original hostname is preserved as
    the ``Host`` header and TLS SNI so vhost selection still works. Guarded clients
    run with ``follow_redirects=False``, so there is no redirect hop to re-pin.
    """

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        original_host = request.url.host or ""
        addrs = await asyncio.to_thread(_resolve_host_addresses, original_host)
        if not addrs or not all(_ip_is_public(a) for a in addrs):
            raise httpx.ConnectError("ssrf_blocked_nonpublic_host", request=request)
        pinned = addrs[0]
        request.url = request.url.copy_with(host=pinned)
        extensions = dict(request.extensions or {})
        extensions.setdefault("sni_hostname", original_host)
        request.extensions = extensions
        return await super().handle_async_request(request)


# ── public API ────────────────────────────────────────────────────────────────


async def collect_security_headers(
    target: str, endpoints: list[str] | None = None, *, ssrf_guard: bool = False
) -> SecurityHeadersResult:
    """Fetch target URL and analyze security-relevant headers.

    When *endpoints* is provided, also scans each additional path and
    aggregates per-endpoint header data into ``per_endpoint_headers``
    and ``endpoint_header_map``.

    Set *ssrf_guard* for attacker-influenced hosts (e.g. recon-discovered
    subdomains): the client refuses any host — including a redirect hop — that
    does not resolve exclusively to public IPs, so the probe can never reach
    internal services or cloud metadata. The apex path leaves it off so lab /
    internal targets stay scannable.
    """
    base_result = SecurityHeadersResult(target=target)
    url = _ensure_https_url(target)
    if not url:
        base_result.error = "empty_target"
        return base_result

    urls_to_try = [url]
    if url.startswith("https://"):
        urls_to_try.append(url.replace("https://", "http://", 1))
    elif url.startswith("http://"):
        urls_to_try.insert(0, url.replace("http://", "https://", 1))

    last_error = ""
    for attempt_url in urls_to_try:
        try:
            client_kwargs: dict[str, Any] = {
                "timeout": httpx.Timeout(_REQUEST_TIMEOUT),
                # Guarded probes do NOT follow redirects: a 3xx to an internal
                # address would otherwise re-open the SSRF vector, and not
                # following keeps the IP-pinned request URL from corrupting any
                # relative-redirect base. The apex path keeps redirect-following.
                "follow_redirects": not ssrf_guard,
                "verify": False,
                "headers": {"User-Agent": _USER_AGENT},
            }
            if ssrf_guard:
                client_kwargs["transport"] = _PublicIpOnlyTransport()
            async with httpx.AsyncClient(**client_kwargs) as client:
                response = await client.get(attempt_url)

            raw_headers: dict[str, str] = dict(response.headers)
            lower_headers: dict[str, str] = {k.lower(): v for k, v in raw_headers.items()}

            findings, score = _analyze_headers(raw_headers)
            present = [f for f in findings if f.present]
            missing = [f for f in findings if not f.present]

            result = SecurityHeadersResult(
                target=target,
                status_code=response.status_code,
                server=lower_headers.get("server"),
                x_powered_by=lower_headers.get("x-powered-by"),
                headers_found={f.header: (f.value or "") for f in present},
                headers_missing=missing,
                headers_present=present,
                all_response_headers=raw_headers,
                score=score,
                findings=findings,
            )

            if endpoints:
                result = await _scan_extra_endpoints(client, result, target, endpoints)

            return result

        except httpx.TimeoutException:
            last_error = f"timeout:{attempt_url}"
            logger.info(
                "security_headers_timeout",
                extra={"event": "security_headers_timeout", "url": attempt_url[:256]},
            )
        except httpx.ConnectError as exc:
            last_error = f"connect_error:{type(exc).__name__}"
            logger.info(
                "security_headers_connect_error",
                extra={
                    "event": "security_headers_connect_error",
                    "url": attempt_url[:256],
                },
            )
        except httpx.HTTPError as exc:
            last_error = f"http_error:{type(exc).__name__}"
            logger.warning(
                "security_headers_http_error",
                extra={
                    "event": "security_headers_http_error",
                    "url": attempt_url[:256],
                    "exc_type": type(exc).__name__,
                },
            )
        except Exception as exc:
            last_error = f"unexpected:{type(exc).__name__}"
            logger.warning(
                "security_headers_unexpected_error",
                extra={
                    "event": "security_headers_unexpected_error",
                    "url": attempt_url[:256],
                    "exc_type": type(exc).__name__,
                },
                exc_info=True,
            )

    base_result.error = last_error or "all_attempts_failed"
    return base_result


def security_headers_result_to_dict(result: SecurityHeadersResult) -> dict[str, Any]:
    """Serialize result to a JSON-compatible dict safe for MinIO / tool_results."""
    return result.model_dump(mode="json")


def _subdomain_header_summary(result: SecurityHeadersResult) -> dict[str, Any]:
    """Trim a per-subdomain probe result to its analysed fields only.

    Drops the raw ``all_response_headers`` / ``per_endpoint_headers`` captures so a
    (public but attacker-influenced) subdomain response cannot smuggle arbitrary
    header bytes into the stored report; the analysed findings, score and
    status/server disclosure signals are kept.
    """
    d = security_headers_result_to_dict(result)
    d.pop("all_response_headers", None)
    d.pop("per_endpoint_headers", None)
    return d


async def collect_subdomain_security_headers(
    apex: str,
    tool_results: dict[str, Any],
    *,
    max_hosts: int,
) -> dict[str, dict[str, Any]]:
    """Bounded, fail-soft per-subdomain security-header probe (REAL-VAL-07 / F7-E2b).

    Probes up to *max_hosts* recon-resolved live subdomains of *apex* with the same
    cheap, sandbox-free GET that :func:`collect_security_headers` runs for the apex
    (the apex itself is excluded — it is already covered by the main collector).
    Returns ``{host: security_headers_dict}`` for the hosts that were probed; a host's
    presence in this map is the "web-tested" signal the report reads. Never raises — a
    probe failure for one host is skipped, and no subdomains simply yields ``{}``.
    """
    if max_hosts < 1:
        return {}
    from src.recon.recon_deep_port_scan import collect_hosts_for_deep_scan

    apex_l = (apex or "").strip().lower().split(":")[0]
    # +1 so the cap counts subdomains only (apex is always first and is skipped).
    hosts = collect_hosts_for_deep_scan(apex_l, tool_results, max_hosts=max_hosts + 1)
    out: dict[str, dict[str, Any]] = {}
    for host in hosts:
        if host == apex_l:
            continue
        if len(out) >= max_hosts:
            break
        # SSRF gate: a subdomain is attacker-influenced — refuse any host that does
        # not resolve exclusively to public IPs before we open a connection to it.
        # The probe itself is guarded too (ssrf_guard=True re-checks every redirect
        # hop); this gate gives the blocked host a clean, logged skip. A blocked
        # host is simply left out of the map → the report marks it "discovered only"
        # (honest), never fabricating a tested status.
        if not await asyncio.to_thread(_host_is_public, host):
            logger.info(
                "subdomain_security_headers_probe_blocked",
                extra={
                    "event": "subdomain_security_headers_probe_blocked",
                    "host": host[:256],
                    "reason": "non_public_or_unresolved",
                },
            )
            continue
        try:
            res = await collect_security_headers(host, ssrf_guard=True)
            out[host] = _subdomain_header_summary(res)
        except Exception:  # noqa: BLE001 - one host's probe never breaks the sweep
            logger.info(
                "subdomain_security_headers_probe_failed",
                extra={
                    "event": "subdomain_security_headers_probe_failed",
                    "host": host[:256],
                },
            )
    return out


async def _scan_extra_endpoints(
    client: httpx.AsyncClient,
    base_result: SecurityHeadersResult,
    base_target: str,
    endpoints: list[str],
) -> SecurityHeadersResult:
    """Scan additional endpoints and aggregate per-endpoint header data."""
    per_endpoint: dict[str, dict[str, str]] = {}
    base_url = _ensure_https_url(base_target) or base_target

    for ep in endpoints[:8]:
        ep = ep if ep.startswith("/") else f"/{ep}"
        full_url = f"{base_url.rstrip('/')}{ep}"
        try:
            resp = await client.get(full_url, follow_redirects=True)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            per_endpoint[ep] = headers
        except Exception:
            per_endpoint[ep] = {}

    base_result.per_endpoint_headers = per_endpoint
    base_result.total_endpoints_scanned = 1 + len(per_endpoint)

    if per_endpoint:
        all_headers: dict[str, dict[str, list[str]]] = {}
        base_hdrs = {k.lower(): v for k, v in (base_result.all_response_headers or {}).items()}
        for hdr_name in sorted(
            set(list(base_hdrs.keys()) + [h for ep_hdrs in per_endpoint.values() for h in ep_hdrs])
        ):
            endpoints_with: list[str] = []
            endpoints_without: list[str] = []
            base_has = hdr_name in base_hdrs
            if base_has:
                endpoints_with.append("/")
            any_ep_has = False
            for ep, ep_hdrs in per_endpoint.items():
                if hdr_name in ep_hdrs:
                    endpoints_with.append(ep)
                    any_ep_has = True
                else:
                    endpoints_without.append(ep)
            if not base_has and not any_ep_has:
                continue
            all_headers[hdr_name] = {
                "endpoints_with": endpoints_with,
                "endpoints_without": endpoints_without,
            }
        base_result.endpoint_header_map = all_headers

    return base_result
