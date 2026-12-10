"""F7-E2b / REAL-VAL-07 — bounded, fail-soft per-subdomain security-header probe.

A deep scan must run at least one web-layer check per discovered subdomain so the
report can mark them tested. The probe reuses the cheap, sandbox-free
``collect_security_headers`` GET, is capped and apex-excluded, and never raises.
The probed-host map is persisted as a Stage-1 artifact the report reads back.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import src.recon.recon_http_headers as rh
from src.orchestration.handlers import build_stage1_subdomain_tests


def _tool_results(subs: list[str]) -> dict:
    return {"subdomains_merged": {"stdout": json.dumps(subs)}}


def test_probe_is_capped_and_excludes_apex(monkeypatch):
    calls: list[str] = []

    async def fake_collect(host):
        calls.append(host)
        return rh.SecurityHeadersResult(target=host, status_code=200)

    monkeypatch.setattr(rh, "collect_security_headers", fake_collect)
    tr = _tool_results(["dev.example.com", "mail.example.com", "api.example.com", "example.com"])
    out = asyncio.run(rh.collect_subdomain_security_headers("example.com", tr, max_hosts=2))
    assert "example.com" not in out  # apex excluded (covered by the main collector)
    assert len(out) == 2  # capped at max_hosts
    assert all(isinstance(v, dict) and v for v in out.values())


def test_probe_is_fail_soft(monkeypatch):
    async def boom(host):
        raise RuntimeError("network down")

    monkeypatch.setattr(rh, "collect_security_headers", boom)
    tr = _tool_results(["dev.example.com"])
    # A probe failure for every host yields {} — never raises.
    out = asyncio.run(rh.collect_subdomain_security_headers("example.com", tr, max_hosts=3))
    assert out == {}


def test_probe_zero_cap_is_noop(monkeypatch):
    async def fake_collect(host):  # pragma: no cover - must never be called
        raise AssertionError("should not probe when cap is 0")

    monkeypatch.setattr(rh, "collect_security_headers", fake_collect)
    out = asyncio.run(
        rh.collect_subdomain_security_headers(
            "example.com", _tool_results(["dev.example.com"]), max_hosts=0
        )
    )
    assert out == {}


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
