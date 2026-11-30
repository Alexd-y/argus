"""Runtime secret resolver — DB overrides win over ``os.environ``, hot-applied.

The admin console stores integration credentials encrypted in the DB. This
resolver loads the ENABLED ones and PATCHES ``os.environ`` so the many existing
``os.environ.get(NAME)`` readers (LLM registry/gateway, data-source clients, intel
adapters) pick up a saved key with **no code change and no restart**. Deleting a
credential restores the original ``os.environ`` value.

Propagation (hot-apply, no restart):
* **Backend** refreshes on startup, periodically, and immediately (``force``) when
  a credential is saved/deleted (admin endpoint).
* **Workers** refresh at the start of each task (Celery ``task_prerun``) via
  :func:`maybe_refresh_sync`.
* A Redis version key (``argus:secrets:version``) gives instant cross-process
  invalidation; if Redis is unreachable the resolver falls back to a time TTL.

All refresh paths are fail-soft — a DB/Redis hiccup never blinds the runtime (it
keeps the last applied overrides and the underlying ``os.environ``).
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession

from src.core.config import settings
from src.integrations import secret_store

logger = logging.getLogger(__name__)

_LOCK: Final[threading.RLock] = threading.RLock()
_CACHE: dict[str, str] = {}
# name -> the os.environ value present BEFORE we first overrode it (None = absent).
_ORIGINALS: dict[str, str | None] = {}

_REFRESH_TTL_SECONDS: Final[float] = 15.0
_VERSION_KEY: Final[str] = "argus:secrets:version"
_last_refresh_monotonic: float = -1e9
_applied_version: int | None = None
_redis_down_until: float = 0.0  # negative cache: skip Redis probes until this time

_sync_engine = None  # lazily built sync SQLAlchemy engine for worker refreshes


# --------------------------------------------------------------------------- #
# Pure core (sync, no I/O)                                                     #
# --------------------------------------------------------------------------- #
def resolve(name: str) -> str | None:
    """Resolve ``name``: a DB override if present, else ``os.environ``."""
    with _LOCK:
        if name in _CACHE:
            return _CACHE[name]
    return os.environ.get(name)


def _restore_env_locked(name: str) -> None:
    original = _ORIGINALS.pop(name, None)
    if original is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = original


def apply_overrides(values: dict[str, str]) -> None:
    """Replace the override set with ``values`` and patch ``os.environ``.

    Keys that were overridden but are absent from ``values`` are restored to their
    original ``os.environ`` state.
    """
    with _LOCK:
        for name in list(_CACHE.keys()):
            if name not in values:
                _restore_env_locked(name)
        for name, value in values.items():
            if name not in _ORIGINALS:
                _ORIGINALS[name] = os.environ.get(name)
            os.environ[name] = value
        _CACHE.clear()
        _CACHE.update(values)


def clear_overrides() -> None:
    """Drop all overrides and restore ``os.environ`` (tests / shutdown)."""
    global _last_refresh_monotonic, _applied_version
    with _LOCK:
        for name in list(_CACHE.keys()):
            _restore_env_locked(name)
        _CACHE.clear()
        _ORIGINALS.clear()
        _last_refresh_monotonic = -1e9
        _applied_version = None


def active_override_names() -> list[str]:
    with _LOCK:
        return sorted(_CACHE.keys())


# --------------------------------------------------------------------------- #
# Refresh scheduling                                                          #
# --------------------------------------------------------------------------- #
def _remote_version() -> int | None:
    """Current Redis version counter, or ``None`` if Redis is unavailable.

    A short negative cache avoids hammering an unreachable Redis on every check
    (keeps the hot path and the test suite fast).
    """
    global _redis_down_until
    url = (settings.redis_url or "").strip()
    if not url or time.monotonic() < _redis_down_until:
        return None
    try:
        import redis  # local import: optional dependency path

        client = redis.Redis.from_url(url, socket_connect_timeout=0.25, socket_timeout=0.25)
        raw = client.get(_VERSION_KEY)
        return int(raw) if raw is not None else 0
    except Exception:
        _redis_down_until = time.monotonic() + 30.0
        return None


def _should_refresh(force: bool) -> bool:
    if force:
        return True
    remote = _remote_version()
    if remote is not None and remote != _applied_version:
        return True
    return (time.monotonic() - _last_refresh_monotonic) > _REFRESH_TTL_SECONDS


def _mark_refreshed() -> None:
    global _last_refresh_monotonic, _applied_version
    _last_refresh_monotonic = time.monotonic()
    ver = _remote_version()
    if ver is not None:
        _applied_version = ver


async def refresh_from_db(session: AsyncSession, *, force: bool = False) -> bool:
    """Load enabled credentials from the DB and apply them. Returns True if it ran.

    Throttled: a non-forced call within the TTL window (and with no Redis version
    bump) is a no-op. Fail-soft on DB error.
    """
    if not _should_refresh(force):
        return False
    try:
        values = await secret_store.get_all_values(session)
    except Exception:
        logger.warning(
            "secret_resolver_refresh_failed",
            extra={"event": "argus.integrations.resolver.refresh_failed"},
        )
        return False
    apply_overrides(values)
    _mark_refreshed()
    return True


def bump_version() -> None:
    """Increment the Redis version so other processes refresh on their next check."""
    global _redis_down_until
    url = (settings.redis_url or "").strip()
    if not url or time.monotonic() < _redis_down_until:
        return
    try:
        import redis

        redis.Redis.from_url(url, socket_connect_timeout=0.25, socket_timeout=0.25).incr(
            _VERSION_KEY
        )
    except Exception:
        _redis_down_until = time.monotonic() + 30.0
        logger.debug(
            "secret_resolver_bump_version_failed",
            extra={"event": "argus.integrations.resolver.bump_failed"},
        )


def _get_sync_engine():
    global _sync_engine
    if _sync_engine is None:
        from sqlalchemy import create_engine

        url = (settings.database_url or "").strip()
        sync_url = url.replace("+asyncpg", "+psycopg").replace(
            "postgresql://", "postgresql+psycopg://"
        )
        _sync_engine = create_engine(sync_url, pool_pre_ping=True, pool_size=1, max_overflow=1)
    return _sync_engine


def maybe_refresh_sync() -> bool:
    """Synchronous refresh for worker processes (Celery ``task_prerun``).

    Throttled like :func:`refresh_from_db`. Builds a short-lived sync session,
    loads enabled credentials, and patches ``os.environ``. Fail-soft.
    """
    if not _should_refresh(force=False):
        return False
    try:
        from sqlalchemy import select
        from sqlalchemy.orm import Session

        from src.db.models import IntegrationCredential
        from src.integrations import secret_crypto

        values: dict[str, str] = {}
        with Session(_get_sync_engine()) as session:
            rows = (
                session.execute(
                    select(IntegrationCredential).where(
                        IntegrationCredential.enabled.is_(True)
                    )
                )
                .scalars()
                .all()
            )
            for row in rows:
                try:
                    values[row.key_name] = secret_crypto.decrypt(row.value_encrypted)
                except secret_crypto.SecretCryptoError:
                    continue
    except Exception:
        logger.warning(
            "secret_resolver_sync_refresh_failed",
            extra={"event": "argus.integrations.resolver.sync_refresh_failed"},
        )
        return False
    apply_overrides(values)
    _mark_refreshed()
    return True


__all__ = [
    "active_override_names",
    "apply_overrides",
    "bump_version",
    "clear_overrides",
    "maybe_refresh_sync",
    "refresh_from_db",
    "resolve",
]
