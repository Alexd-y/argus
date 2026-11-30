"""Encrypted integration-credential store (admin /admin/system secret store).

Thin async DAO over :class:`IntegrationCredential`. Values are encrypted at rest
via :mod:`src.integrations.secret_crypto`; cleartext is returned only by the
explicit ``get_value`` / ``get_all_values`` accessors (never by the metadata list).

Platform-global: these are the ``.env``-level keys, not tenant-scoped.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models import IntegrationCredential
from src.integrations import secret_crypto
from src.integrations.secret_crypto import SecretCryptoError


@dataclass(frozen=True)
class CredentialMeta:
    """Non-secret view of a stored credential (safe for admin list responses)."""

    key_name: str
    is_set: bool
    last4: str
    enabled: bool
    updated_by: str | None
    updated_at: datetime | None


def _last4(value: str) -> str:
    return value[-4:] if len(value) >= 4 else value


async def _row(db: AsyncSession, key_name: str) -> IntegrationCredential | None:
    result = await db.execute(
        select(IntegrationCredential).where(IntegrationCredential.key_name == key_name)
    )
    return result.scalar_one_or_none()


async def set_value(
    db: AsyncSession, key_name: str, value: str, *, updated_by: str | None = None
) -> None:
    """Upsert an encrypted credential. Saving (re)enables the row. Refuses empty."""
    if not value or not value.strip():
        raise ValueError("refuse to store an empty integration secret")
    encrypted = secret_crypto.encrypt(value)
    row = await _row(db, key_name)
    if row is None:
        db.add(
            IntegrationCredential(
                key_name=key_name,
                value_encrypted=encrypted,
                enabled=True,
                updated_by=updated_by,
            )
        )
    else:
        row.value_encrypted = encrypted
        row.enabled = True
        row.updated_by = updated_by
    await db.commit()


async def get_value(db: AsyncSession, key_name: str) -> str | None:
    """Decrypt and return the cleartext value, or ``None`` if not stored."""
    row = await _row(db, key_name)
    if row is None:
        return None
    return secret_crypto.decrypt(row.value_encrypted)


async def delete(db: AsyncSession, key_name: str) -> bool:
    """Delete a credential. Returns ``True`` if a row was removed."""
    row = await _row(db, key_name)
    if row is None:
        return False
    await db.delete(row)
    await db.commit()
    return True


async def set_enabled(db: AsyncSession, key_name: str, *, enabled: bool) -> bool:
    """Toggle the enabled flag. Returns ``True`` if a row was updated."""
    row = await _row(db, key_name)
    if row is None:
        return False
    row.enabled = enabled
    await db.commit()
    return True


async def list_meta(db: AsyncSession) -> list[CredentialMeta]:
    """All stored credentials as non-secret metadata (masked ``last4`` only)."""
    rows = (
        (await db.execute(select(IntegrationCredential).order_by(IntegrationCredential.key_name)))
        .scalars()
        .all()
    )
    metas: list[CredentialMeta] = []
    for row in rows:
        try:
            last4 = _last4(secret_crypto.decrypt(row.value_encrypted))
        except SecretCryptoError:
            last4 = ""  # undecryptable (key rotated out) — surface as set-but-unreadable
        metas.append(
            CredentialMeta(
                key_name=row.key_name,
                is_set=True,
                last4=last4,
                enabled=row.enabled,
                updated_by=row.updated_by,
                updated_at=row.updated_at,
            )
        )
    return metas


async def get_all_values(db: AsyncSession) -> dict[str, str]:
    """Decrypt every ENABLED credential → ``{key_name: value}`` (resolver bulk load).

    Undecryptable rows are skipped (never raise mid-load), so one bad row cannot
    blind the whole runtime resolver.
    """
    rows = (
        (
            await db.execute(
                select(IntegrationCredential).where(IntegrationCredential.enabled.is_(True))
            )
        )
        .scalars()
        .all()
    )
    out: dict[str, str] = {}
    for row in rows:
        try:
            out[row.key_name] = secret_crypto.decrypt(row.value_encrypted)
        except SecretCryptoError:
            continue
    return out


__all__ = [
    "CredentialMeta",
    "delete",
    "get_all_values",
    "get_value",
    "list_meta",
    "set_enabled",
    "set_value",
]
