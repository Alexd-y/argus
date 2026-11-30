"""Admin integrations API — catalog / save / delete / test (end-to-end via ASGI)."""
from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from src.api.routers.admin_integrations import router
from src.auth.admin_dependencies import require_admin, require_admin_mfa_passed
from src.core.config import settings
from src.db.models import IntegrationCredential
from src.db.session import get_db
from src.integrations import probes, secret_crypto, secret_resolver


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
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def _override_db() -> AsyncIterator[Any]:
        async with maker() as s:
            yield s

    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[require_admin] = lambda: None
    app.dependency_overrides[require_admin_mfa_passed] = lambda: None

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
