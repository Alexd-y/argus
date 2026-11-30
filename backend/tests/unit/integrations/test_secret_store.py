"""Encrypted integration-credential DB store (admin /admin/system).

Global (not per-tenant) platform secrets, encrypted at rest via secret_crypto.
Self-contained aiosqlite engine — only the one table is created.
"""
from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from src.core.config import settings
from src.db.models import IntegrationCredential
from src.integrations import secret_crypto, secret_store


@pytest.fixture(autouse=True)
def _kek(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "argus_secrets_kek", Fernet.generate_key().decode())
    secret_crypto.reset_cache()
    yield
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


async def test_set_then_get_roundtrips_plaintext(session: AsyncSession) -> None:
    await secret_store.set_value(session, "OPENAI_API_KEY", "sk-live-123", updated_by="admin")
    assert await secret_store.get_value(session, "OPENAI_API_KEY") == "sk-live-123"


async def test_value_is_encrypted_at_rest(session: AsyncSession) -> None:
    await secret_store.set_value(session, "SHODAN_API_KEY", "plaintext-key", updated_by="admin")
    row = (
        await session.execute(
            select(IntegrationCredential).where(
                IntegrationCredential.key_name == "SHODAN_API_KEY"
            )
        )
    ).scalar_one()
    assert row.value_encrypted != "plaintext-key"
    assert "plaintext-key" not in row.value_encrypted


async def test_set_twice_upserts_single_row(session: AsyncSession) -> None:
    await secret_store.set_value(session, "DEEPSEEK_API_KEY", "old", updated_by="a")
    await secret_store.set_value(session, "DEEPSEEK_API_KEY", "new", updated_by="b")
    assert await secret_store.get_value(session, "DEEPSEEK_API_KEY") == "new"
    rows = (
        await session.execute(
            select(IntegrationCredential).where(
                IntegrationCredential.key_name == "DEEPSEEK_API_KEY"
            )
        )
    ).scalars().all()
    assert len(rows) == 1
    assert rows[0].updated_by == "b"


async def test_delete_removes_row(session: AsyncSession) -> None:
    await secret_store.set_value(session, "KIMI_API_KEY", "v", updated_by="a")
    assert await secret_store.delete(session, "KIMI_API_KEY") is True
    assert await secret_store.get_value(session, "KIMI_API_KEY") is None
    assert await secret_store.delete(session, "KIMI_API_KEY") is False  # already gone


async def test_get_value_missing_returns_none(session: AsyncSession) -> None:
    assert await secret_store.get_value(session, "NOPE_API_KEY") is None


async def test_list_meta_masks_value(session: AsyncSession) -> None:
    await secret_store.set_value(session, "VIRUSTOTAL_API_KEY", "abcd1234efgh", updated_by="admin")
    metas = await secret_store.list_meta(session)
    by_name = {m.key_name: m for m in metas}
    assert "VIRUSTOTAL_API_KEY" in by_name
    m = by_name["VIRUSTOTAL_API_KEY"]
    assert m.is_set is True
    assert m.last4 == "efgh"
    assert m.enabled is True
    # The meta never carries the cleartext value.
    assert not hasattr(m, "value")


async def test_get_all_values_returns_only_enabled(session: AsyncSession) -> None:
    await secret_store.set_value(session, "A_KEY", "1", updated_by="x")
    await secret_store.set_value(session, "B_KEY", "2", updated_by="x")
    await secret_store.set_enabled(session, "B_KEY", enabled=False)
    allvals = await secret_store.get_all_values(session)
    assert allvals == {"A_KEY": "1"}


async def test_set_empty_value_refused(session: AsyncSession) -> None:
    with pytest.raises(ValueError):
        await secret_store.set_value(session, "X_KEY", "   ", updated_by="a")
