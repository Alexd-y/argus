"""088 — payload generation cache (§8.1, plan 2026-12-22).

One row per LLM-generated payload batch (base + bypass variants), keyed by
(tenant_id, context_hash) so an identical vulnerability-class + target-context
request re-uses a previously generated batch instead of re-calling the LLM.
Audit + reuse for the on-the-fly payload engine; tenant-scoped with FORCE row
level security, consistent with the other tenant tables.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "088"
down_revision: str | None = "087"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "payload_generation_cache"
_POLICY = "tenant_isolation"
_JSON = postgresql.JSONB().with_variant(sa.JSON(), "sqlite")


def _has_table(name: str) -> bool:
    return name in sa.inspect(op.get_bind()).get_table_names()


def upgrade() -> None:
    if not _has_table(_TABLE):
        op.create_table(
            _TABLE,
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column(
                "tenant_id",
                sa.String(length=36),
                sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column(
                "scan_id",
                sa.String(length=36),
                sa.ForeignKey("scans.id", ondelete="CASCADE"),
                nullable=True,
            ),
            sa.Column("vuln_class", sa.String(length=64), nullable=False),
            sa.Column("context_hash", sa.String(length=64), nullable=False),
            sa.Column("payloads", _JSON, nullable=False),
            sa.Column("llm_mode", sa.String(length=16), nullable=True),
            sa.Column("task_type", sa.String(length=64), nullable=False),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                server_default=sa.text("now()"),
                nullable=False,
            ),
            sa.UniqueConstraint("tenant_id", "context_hash", name="uq_payload_gen_cache_tenant_ctx"),
        )
        op.create_index(
            "ix_payload_generation_cache_tenant_id", _TABLE, ["tenant_id"]
        )
        op.create_index("ix_payload_generation_cache_scan_id", _TABLE, ["scan_id"])
        op.create_index(
            "ix_payload_generation_cache_context_hash", _TABLE, ["context_hash"]
        )

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(f'ALTER TABLE "{_TABLE}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE "{_TABLE}" FORCE ROW LEVEL SECURITY')
        op.execute(f'DROP POLICY IF EXISTS {_POLICY} ON "{_TABLE}"')
        op.execute(
            f"""
            CREATE POLICY {_POLICY} ON "{_TABLE}"
                USING (tenant_id = current_setting('app.current_tenant_id', true)::text)
                WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::text)
            """
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(f'DROP POLICY IF EXISTS {_POLICY} ON "{_TABLE}"')
    if _has_table(_TABLE):
        op.drop_index("ix_payload_generation_cache_context_hash", table_name=_TABLE)
        op.drop_index("ix_payload_generation_cache_scan_id", table_name=_TABLE)
        op.drop_index("ix_payload_generation_cache_tenant_id", table_name=_TABLE)
        op.drop_table(_TABLE)
