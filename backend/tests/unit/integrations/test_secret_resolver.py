"""Runtime secret resolver — DB overrides win over os.environ, hot-applied.

The resolver loads enabled credentials from the DB and PATCHES ``os.environ`` so
the many existing ``os.environ.get(NAME)`` readers (LLM registry, gateway, data
sources, intel adapters) pick up a saved key with no code change and no restart.
Deleting a key restores the original ``os.environ`` value.
"""
from __future__ import annotations

import os
from collections.abc import AsyncIterator

import pytest
from cryptography.fernet import Fernet
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from src.core.config import settings
from src.db.models import IntegrationCredential
from src.integrations import secret_crypto, secret_resolver, secret_store


@pytest.fixture(autouse=True)
def _env_and_kek(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "argus_secrets_kek", Fernet.generate_key().decode())
    secret_crypto.reset_cache()
    secret_resolver.clear_overrides()
    yield
    secret_resolver.clear_overrides()
    secret_crypto.reset_cache()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(IntegrationCredential.__table__.create)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as s:
        yield s
    await engine.dispose()


def test_resolve_falls_back_to_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOME_PROVIDER_KEY", "env-value")
    assert secret_resolver.resolve("SOME_PROVIDER_KEY") == "env-value"


def test_resolve_missing_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEFINITELY_UNSET_KEY", raising=False)
    assert secret_resolver.resolve("DEFINITELY_UNSET_KEY") is None


def test_apply_overrides_wins_and_patches_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "from-env")
    secret_resolver.apply_overrides({"OPENAI_API_KEY": "from-db"})
    assert secret_resolver.resolve("OPENAI_API_KEY") == "from-db"
    # The patch must reach os.environ so legacy os.environ.get readers see it.
    assert os.environ["OPENAI_API_KEY"] == "from-db"


def test_removing_override_restores_original_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "original-env")
    secret_resolver.apply_overrides({"SHODAN_API_KEY": "db-val"})
    assert os.environ["SHODAN_API_KEY"] == "db-val"
    # Next refresh no longer has the key → restore the original env value.
    secret_resolver.apply_overrides({})
    assert os.environ["SHODAN_API_KEY"] == "original-env"
    assert secret_resolver.resolve("SHODAN_API_KEY") == "original-env"


def test_override_of_absent_env_is_removed_on_restore(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BRAND_NEW_KEY", raising=False)
    secret_resolver.apply_overrides({"BRAND_NEW_KEY": "db-only"})
    assert os.environ["BRAND_NEW_KEY"] == "db-only"
    secret_resolver.clear_overrides()
    assert "BRAND_NEW_KEY" not in os.environ


async def test_refresh_from_db_applies_enabled_only(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("A_KEY", raising=False)
    monkeypatch.delenv("B_KEY", raising=False)
    await secret_store.set_value(session, "A_KEY", "aval", updated_by="x")
    await secret_store.set_value(session, "B_KEY", "bval", updated_by="x")
    await secret_store.set_enabled(session, "B_KEY", enabled=False)
    await secret_resolver.refresh_from_db(session, force=True)
    assert secret_resolver.resolve("A_KEY") == "aval"
    assert secret_resolver.resolve("B_KEY") is None  # disabled → not applied


async def test_refresh_is_throttled_unless_forced(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("T_KEY", raising=False)
    await secret_store.set_value(session, "T_KEY", "v1", updated_by="x")
    await secret_resolver.refresh_from_db(session, force=True)
    assert secret_resolver.resolve("T_KEY") == "v1"
    # Update DB; a non-forced refresh within the TTL window must be a no-op.
    await secret_store.set_value(session, "T_KEY", "v2", updated_by="x")
    await secret_resolver.refresh_from_db(session, force=False)
    assert secret_resolver.resolve("T_KEY") == "v1"  # throttled
    await secret_resolver.refresh_from_db(session, force=True)
    assert secret_resolver.resolve("T_KEY") == "v2"  # forced
