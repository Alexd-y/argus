"""S6 — sherlock OSINT adapter + OpenAPI/Postman ingest unit tests (offline)."""

from __future__ import annotations

import pytest

from src.pipeline.contracts.finding_dto import EvidenceTier
from src.recon.openapi_ingest import ingest_openapi, ingest_postman, ingest_spec
from src.recon.osint.sherlock_adapter import (
    build_sherlock_va_argv,
    normalize_sherlock_findings,
    parse_sherlock_stdout,
)
from src.recon.schemas.base import FindingType

# --- sherlock -------------------------------------------------------------

_SHERLOCK_OUT = """\
[*] Checking username alice on:
[+] GitHub: https://github.com/alice
[+] Twitter: https://twitter.com/alice
[-] Reddit: Not Found!
"""


def test_build_argv_is_list_and_validates():
    argv = build_sherlock_va_argv("alice", timeout_sec=5)
    assert isinstance(argv, list) and argv[0] == "sherlock"
    assert "--print-found" in argv
    # Username goes after a '--' separator so it can never be parsed as a flag.
    assert argv[-2:] == ["--", "alice"]
    with pytest.raises(ValueError):
        build_sherlock_va_argv("bad user; rm -rf /")  # injection attempt rejected
    with pytest.raises(ValueError):
        build_sherlock_va_argv("--output=/etc/passwd")  # leading-dash arg injection rejected
    with pytest.raises(ValueError):
        build_sherlock_va_argv("-rf")


def test_parse_found_lines_only():
    rows = parse_sherlock_stdout(_SHERLOCK_OUT)
    urls = {r["url"] for r in rows}
    assert "https://github.com/alice" in urls
    assert "https://twitter.com/alice" in urls
    assert all("Not Found" not in r["url"] for r in rows)
    assert len(rows) == 2  # the [-] Reddit line is excluded


def test_normalize_caps_tier_and_hides_from_midgard():
    rows = normalize_sherlock_findings(parse_sherlock_stdout(_SHERLOCK_OUT), username="alice")
    assert rows
    for r in rows:
        assert r["finding_type"] == FindingType.OSINT_ENTRY
        assert r["source_tool"] == "sherlock"
        assert r["evidence_tier"] == int(EvidenceTier.SUSPECTED)  # cap
        assert r["midgard_visible"] is False


def test_normalize_dedups():
    raw = [{"site": "GitHub", "url": "https://github.com/alice"}] * 3
    assert len(normalize_sherlock_findings(raw, username="alice")) == 1


# --- openapi / postman ----------------------------------------------------

_OPENAPI = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://api.test/v1"}],
    "security": [{"bearer": []}],
    "paths": {
        "/users/{id}": {
            "get": {"operationId": "getUser", "parameters": [{"name": "id", "in": "path"}]},
            "delete": {"operationId": "delUser"},
        },
        "/health": {"get": {"security": []}},
    },
}

_POSTMAN = {
    "info": {"name": "c"},
    "item": [
        {"name": "folder", "item": [
            {"request": {"method": "POST", "url": {"raw": "https://api.test/login"}, "auth": {"type": "bearer"}}},
        ]},
        {"request": {"method": "GET", "url": "https://api.test/ping"}},
    ],
}


def test_openapi_endpoint_map():
    eps = ingest_openapi(_OPENAPI)
    sigs = {(e.method, e.path) for e in eps}
    assert ("GET", "/users/{id}") in sigs
    assert ("DELETE", "/users/{id}") in sigs
    assert ("GET", "/health") in sigs
    get_user = next(e for e in eps if e.operation_id == "getUser")
    assert get_user.url == "https://api.test/v1/users/{id}"
    assert get_user.parameters == ["id"]
    assert get_user.requires_auth is True  # global security applies


def test_postman_endpoint_map():
    eps = ingest_postman(_POSTMAN)
    sigs = {(e.method, e.path) for e in eps}
    assert ("POST", "/login") in sigs
    assert ("GET", "/ping") in sigs
    login = next(e for e in eps if e.path == "/login")
    assert login.requires_auth is True


def test_ingest_spec_autodetect_and_fail_soft():
    assert len(ingest_spec(_OPENAPI)) == 3
    assert len(ingest_spec(_POSTMAN)) == 2
    assert ingest_spec({}) == []
    assert ingest_spec(None) == []  # type: ignore[arg-type]


def test_flags_default_on():
    from src.core.config import settings

    assert settings.osint_sherlock_enabled is True
    assert settings.dast_caido_proxy_enabled is True
    assert settings.recon_openapi_ingest_enabled is True
    assert settings.sast_codex_enabled is True
