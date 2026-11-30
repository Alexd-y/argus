"""Admin integrations API — catalog / save / delete / test (end-to-end via ASGI)."""
from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from src.api.routers.admin_integrations import (
    _require_super_admin_session,
    _super_admin_read,
    _super_admin_write,
    router,
)
from src.auth.admin_sessions import SessionPrincipal
from src.core.config import settings
from src.db.models import IntegrationCredential
from src.db.session import get_db
from src.integrations import probes, secret_crypto, secret_resolver

def _principal(role: str) -> SessionPrincipal:
    now = datetime.now(timezone.utc)
    return SessionPrincipal(
        subject=f"{role}@test",
        role=role,
        tenant_id=None,
        expires_at=now + timedelta(hours=1),
        created_at=now,
        last_used_at=now,
    )


_SUPER = _principal("super-admin")


class _FakeState:
    def __init__(self, principal: SessionPrincipal | None) -> None:
        self.admin_session = principal


class _FakeRequest:
    def __init__(self, principal: SessionPrincipal | None) -> None:
        self.state = _FakeState(principal)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "argus_secrets_kek", Fernet.generate_key().decode())
    secret_crypto.reset_cache()
    secret_resolver.clear_overrides()
    yield
    secret_resolver.clear_overrides()
    secret_crypto.reset_cache()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    engine = create_async_engine(
        "sqlite+aiosqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    async with engine.begin() as conn:
        await conn.run_sync(IntegrationCredential.__table__.create)
        # audit_logs uses a Postgres JSONB column that sqlite can't DDL-compile;
        # create a sqlite-shaped table (TEXT details) so the ORM insert still runs.
        await conn.exec_driver_sql(
            "CREATE TABLE audit_logs ("
            "id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT, "
            "action TEXT NOT NULL, resource_type TEXT, resource_id TEXT, "
            "details TEXT, ip_address TEXT, "
            "created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
        )
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def _override_db() -> AsyncIterator[Any]:
        async with maker() as s:
            yield s

    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[_super_admin_read] = lambda: _SUPER
    app.dependency_overrides[_super_admin_write] = lambda: _SUPER

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://t") as c:
        yield c
    await engine.dispose()


async def test_catalog_lists_groups_and_resources(client: AsyncClient) -> None:
    r = await client.get("/api/v1/admin/integrations/catalog")
    assert r.status_code == 200
    data = r.json()
    assert "Cloud LLM" in data["groups"]
    ids = {res["id"] for res in data["resources"]}
    assert {"openai", "deepseek", "shodan"} <= ids


async def test_save_then_catalog_shows_set_and_masked(client: AsyncClient) -> None:
    r = await client.put(
        "/api/v1/admin/integrations/credentials/OPENAI_API_KEY", json={"value": "sk-live-abcd1234"}
    )
    assert r.status_code == 200
    assert r.json()["last4"] == "1234"

    cat = (await client.get("/api/v1/admin/integrations/catalog")).json()
    openai = next(res for res in cat["resources"] if res["id"] == "openai")
    field = openai["fields"][0]
    assert field["is_set"] is True
    assert field["source"] == "db"
    assert field["last4"] == "1234"
    assert field["value"] == ""  # secret never echoed


async def test_save_unknown_key_404(client: AsyncClient) -> None:
    r = await client.put(
        "/api/v1/admin/integrations/credentials/NOT_A_REAL_KEY", json={"value": "x"}
    )
    assert r.status_code == 404


async def test_delete_removes(client: AsyncClient) -> None:
    await client.put(
        "/api/v1/admin/integrations/credentials/SHODAN_API_KEY", json={"value": "shodan-xyz"}
    )
    r = await client.request(
        "DELETE", "/api/v1/admin/integrations/credentials/SHODAN_API_KEY"
    )
    assert r.status_code == 200 and r.json()["removed"] is True


async def test_test_connection_endpoint_ok(client: AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    await client.put(
        "/api/v1/admin/integrations/credentials/OPENAI_API_KEY", json={"value": "sk-x"}
    )

    async def fake(*_a: Any, **_k: Any) -> tuple[int, Any]:
        return 200, {"data": []}

    monkeypatch.setattr(probes, "_probe_request", fake)
    r = await client.post("/api/v1/admin/integrations/openai/test")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["status"] == "ok"


async def test_test_connection_unknown_resource_404(client: AsyncClient) -> None:
    r = await client.post("/api/v1/admin/integrations/nope/test")
    assert r.status_code == 404


async def test_balance_unsupported_resource_returns_detail(client: AsyncClient) -> None:
    r = await client.post("/api/v1/admin/integrations/openai/balance")
    assert r.status_code == 200
    assert r.json()["available"] is False


# --- Authorization: platform secrets are super-admin + session only ------------
def test_super_admin_gate_rejects_non_super_role() -> None:
    with pytest.raises(HTTPException) as exc:
        _require_super_admin_session(_FakeRequest(_principal("operator")))  # type: ignore[arg-type]
    assert exc.value.status_code == 403


def test_super_admin_gate_rejects_legacy_key_no_principal() -> None:
    # Legacy X-Admin-Key path carries no SessionPrincipal → must be refused.
    with pytest.raises(HTTPException) as exc:
        _require_super_admin_session(_FakeRequest(None))  # type: ignore[arg-type]
    assert exc.value.status_code == 403


def test_super_admin_gate_allows_super_admin_session() -> None:
    assert _require_super_admin_session(_FakeRequest(_SUPER)) is _SUPER  # type: ignore[arg-type]
