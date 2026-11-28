"""Alembic env — async migrations with SQLAlchemy 2.0."""

import asyncio
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context

# Ensure backend root is in path for src imports
_backend_root = Path(__file__).resolve().parent.parent
if str(_backend_root) not in sys.path:
    sys.path.insert(0, str(_backend_root))
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config
from src.core.config import settings
from src.db.models import Base
import src.db.models_recon  # noqa: F401 — register recon models in Base.metadata
import src.db.models_web_workbench  # noqa: F401 — register web workbench models in Base.metadata
import src.execution_mode.models  # noqa: F401 — register execution-mode / LAB rows
import src.quick.models  # noqa: F401 — register Quick execution-mode rows
import src.cairn.models  # noqa: F401 — register Cairn blackboard models in Base.metadata
import src.cairn.directives.models  # noqa: F401 — register Cairn directive model in Base.metadata
import src.cairn.workers.models  # noqa: F401 — register Cairn worker-config model in Base.metadata
import src.findings.models  # noqa: F401 — R-7.5: register findings models so autogenerate sees them
import src.rag.models  # noqa: F401 — R-7.5: register RAG models so autogenerate sees them
import src.intel.dark_web.models  # noqa: F401 — register dark-web monitoring models so autogenerate sees them
import src.orchestration.coverage.models  # noqa: F401 — S3: register coverage-ledger model so autogenerate sees it

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

config.set_main_option("sqlalchemy.url", settings.database_url)
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Run migrations in 'online' mode with async engine."""
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
