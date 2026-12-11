"""F7-E2b / REAL-VAL-07 — bounded, fail-soft per-subdomain security-header probe.

A deep scan must run at least one web-layer check per discovered subdomain so the
report can mark them tested. The probe reuses the cheap, sandbox-free
``collect_security_headers`` GET, is capped and apex-excluded, and never raises.
The probed-host map is persisted as a Stage-1 artifact the report reads back.

Because a recon-discovered subdomain is attacker-influenced, the probe is also an
SSRF guard: a host is refused unless it resolves exclusively to public IPs, both at
a pre-connection gate and on every redirect hop inside the request.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import src.recon.recon_http_headers as rh
from src.orchestration.handlers import build_stage1_subdomain_tests


def _tool_results(subs: list[str]) -> dict:
    return {"subdomains_merged": {"stdout": json.dumps(subs)}}


def _allow_all_public(monkeypatch):
    """Treat every host as resolving to public IPs (bypass real DNS in tests)."""
    monkeypatch.setattr(rh, "_host_is_public", lambda host: True)


def test_probe_is_capped_and_excludes_apex(monkeypatch):
    calls: list[str] = []

    async def fake_collect(host, *args, **kwargs):
        calls.append(host)
        return rh.SecurityHeadersResult(target=host, status_code=200)

    _allow_all_public(monkeypatch)
    monkeypatch.setattr(rh, "collect_security_headers", fake_collect)
    tr = _tool_results(["dev.example.com", "mail.example.com", "api.example.com", "example.com"])
    out = asyncio.run(rh.collect_subdomain_security_headers("example.com", tr, max_hosts=2))
    assert "example.com" not in out  # apex excluded (covered by the main collector)
    assert len(out) == 2  # capped at max_hosts
    assert all(isinstance(v, dict) and v for v in out.values())


def test_probe_is_fail_soft(monkeypatch):
    async def boom(host, *args, **kwargs):
        raise RuntimeError("network down")

    _allow_all_public(monkeypatch)
    monkeypatch.setattr(rh, "collect_security_headers", boom)
    tr = _tool_results(["dev.example.com"])
    # A probe failure for every host yields {} — never raises.
    out = asyncio.run(rh.collect_subdomain_security_headers("example.com", tr, max_hosts=3))
    assert out == {}


def test_probe_zero_cap_is_noop(monkeypatch):
    async def fake_collect(host, *args, **kwargs):  # pragma: no cover - must never be called
        raise AssertionError("should not probe when cap is 0")

    monkeypatch.setattr(rh, "collect_security_headers", fake_collect)
    out = asyncio.run(
        rh.collect_subdomain_security_headers(
            "example.com", _tool_results(["dev.example.com"]), max_hosts=0
        )
    )
    assert out == {}


def test_probe_strips_raw_header_dumps(monkeypatch):
    """Stored per-subdomain dict keeps analysed fields but not raw header captures."""

    async def fake_collect(host, *args, **kwargs):
        return rh.SecurityHeadersResult(
            target=host,
            status_code=200,
            all_response_headers={"x-secret": "leak", "server": "nginx"},
            per_endpoint_headers={"/": {"x-secret": "leak"}},
            score=70,
        )

    _allow_all_public(monkeypatch)
    monkeypatch.setattr(rh, "collect_security_headers", fake_collect)
    out = asyncio.run(
        rh.collect_subdomain_security_headers(
            "example.com", _tool_results(["dev.example.com"]), max_hosts=1
        )
    )
    row = out["dev.example.com"]
    assert row["score"] == 70  # analysed signal kept
    assert "all_response_headers" not in row  # raw capture dropped
    assert "per_endpoint_headers" not in row


# --------------------------------------------------------------------------- #
# SSRF guard
# --------------------------------------------------------------------------- #


def test_ip_is_public_classifies_ranges():
    assert rh._ip_is_public("93.184.216.34") is True  # public unicast (example.com)
    assert rh._ip_is_public("8.8.8.8") is True
    # Everything an in-scope target must never steer an in-process probe toward:
    assert rh._ip_is_public("169.254.169.254") is False  # cloud IMDS (link-local)
    assert rh._ip_is_public("127.0.0.1") is False  # loopback
    assert rh._ip_is_public("10.0.0.5") is False  # RFC1918
    assert rh._ip_is_public("192.168.1.1") is False
    assert rh._ip_is_public("172.16.0.1") is False
    assert rh._ip_is_public("0.0.0.0") is False  # unspecified
    assert rh._ip_is_public("224.0.0.1") is False  # multicast
    assert rh._ip_is_public("100.64.0.1") is False  # CGNAT (is_global allowlist catches it)
    assert rh._ip_is_public("192.0.2.1") is False  # TEST-NET-1
    assert rh._ip_is_public("::1") is False  # IPv6 loopback
    assert rh._ip_is_public("fd00::1") is False  # IPv6 ULA (private)
    assert rh._ip_is_public("fe80::1") is False  # IPv6 link-local
    assert rh._ip_is_public("::ffff:10.0.0.5") is False  # IPv4-mapped private
    assert rh._ip_is_public("2002:0a00:0005::1") is False  # 6to4-embedded RFC1918
    assert rh._ip_is_public("64:ff9b::0a00:0005") is False  # NAT64-embedded RFC1918
    assert rh._ip_is_public("not-an-ip") is False


def test_guard_transport_pins_to_validated_ip(monkeypatch):
    """The guard rewrites the connection to a validated IP but keeps Host + SNI."""
    import httpx

    monkeypatch.setattr(rh, "_resolve_host_addresses", lambda host: ["93.184.216.34"])

    seen: dict[str, object] = {}

    async def fake_super(self, request):
        seen["url_host"] = request.url.host
        seen["host_header"] = request.headers.get("host")
        seen["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, headers={"server": "nginx"}, request=request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", fake_super)
    res = asyncio.run(rh.collect_security_headers("sub.example.com", ssrf_guard=True))
    assert res.status_code == 200
    assert seen["url_host"] == "93.184.216.34"  # pinned to the validated IP (no re-lookup)
    assert seen["host_header"] == "sub.example.com"  # original hostname preserved
    assert seen["sni"] == "sub.example.com"  # TLS SNI kept for correct vhost


def test_host_is_public_fails_closed(monkeypatch):
    # Unresolvable → rejected.
    monkeypatch.setattr(rh, "_resolve_host_addresses", lambda host: [])
    assert rh._host_is_public("ghost.example.com") is False
    # All-public → allowed.
    monkeypatch.setattr(rh, "_resolve_host_addresses", lambda host: ["93.184.216.34"])
    assert rh._host_is_public("good.example.com") is True
    # Any non-public address rejects the whole host (mixed resolution).
    monkeypatch.setattr(rh, "_resolve_host_addresses", lambda host: ["93.184.216.34", "10.0.0.5"])
    assert rh._host_is_public("mixed.example.com") is False


def test_probe_skips_subdomain_resolving_to_metadata_ip(monkeypatch):
    """A subdomain pointed at a private / cloud-metadata IP is skipped, not probed."""
    resolved = {
        "dev.example.com": ["93.184.216.34"],  # public → probed
        "internal.example.com": ["169.254.169.254"],  # IMDS → blocked
        "db.example.com": ["10.0.0.5"],  # RFC1918 → blocked
    }
    monkeypatch.setattr(rh, "_resolve_host_addresses", lambda host: resolved.get(host, []))

    probed: list[str] = []

    async def fake_collect(host, *args, **kwargs):
        probed.append(host)
        assert kwargs.get("ssrf_guard") is True  # guarded path for subdomains
        return rh.SecurityHeadersResult(target=host, status_code=200)

    monkeypatch.setattr(rh, "collect_security_headers", fake_collect)
    tr = _tool_results(["dev.example.com", "internal.example.com", "db.example.com"])
    out = asyncio.run(rh.collect_subdomain_security_headers("example.com", tr, max_hosts=5))

    assert set(out) == {"dev.example.com"}  # only the public host
    assert probed == ["dev.example.com"]  # blocked hosts never reach the network


def test_collect_security_headers_guard_blocks_private_host(monkeypatch):
    """ssrf_guard transport aborts before any socket when the host is non-public."""
    monkeypatch.setattr(rh, "_resolve_host_addresses", lambda host: ["10.0.0.5"])
    res = asyncio.run(rh.collect_security_headers("internal.example.com", ssrf_guard=True))
    assert res.status_code is None  # never fetched
    assert res.error and res.error.startswith("connect_error")


# --------------------------------------------------------------------------- #
# Stage-1 persistence builder
# --------------------------------------------------------------------------- #


def test_build_stage1_subdomain_tests_reads_tool_results():
    recon_out = SimpleNamespace(
        tool_results={"security_headers_subdomains": {"dev.example.com": {"status_code": 200}}}
    )
    assert build_stage1_subdomain_tests(recon_out) == {"dev.example.com": {"status_code": 200}}


def test_build_stage1_subdomain_tests_empty_when_absent():
    assert build_stage1_subdomain_tests(SimpleNamespace(tool_results={})) == {}
    assert build_stage1_subdomain_tests(SimpleNamespace()) == {}
