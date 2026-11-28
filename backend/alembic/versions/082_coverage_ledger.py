"""S3 — coverage_ledger table (asset test coverage).

Tracks {asset/endpoint/trust-boundary/input-surface} x check-class units with a
status of unchecked|checked|gap, per scan, tenant-isolated with RLS.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "082"
down_revision: str | None = "081"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_POLICY = "tenant_isolation"
_JSON = postgresql.JSONB().with_variant(sa.JSON(), "sqlite")
_TABLES = ("coverage_ledger",)


def _has_table(name: str) -> bool:
    return name in sa.inspect(op.get_bind()).get_table_names()


def _enable_rls(table: str) -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
    op.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
    op.execute(f'DROP POLICY IF EXISTS {_POLICY} ON "{table}"')
    op.execute(
        f'CREATE POLICY {_POLICY} ON "{table}" '
        "USING (tenant_id = current_setting('app.current_tenant_id', true)::text) "
        "WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::text)"
    )


def upgrade() -> None:
    if not _has_table("coverage_ledger"):
        op.create_table(
            "coverage_ledger",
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
                nullable=False,
            ),
            sa.Column("unit_kind", sa.String(length=20), nullable=False),
            sa.Column("unit_ref", sa.Text(), nullable=False),
            sa.Column("check_class", sa.String(length=40), nullable=False),
            sa.Column(
                "status",
                sa.String(length=16),
                nullable=False,
                server_default=sa.text("'unchecked'"),
            ),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                server_default=sa.text("now()"),
                nullable=False,
            ),
        )
        op.create_index(
            "ix_coverage_ledger_scan", "coverage_ledger", ["tenant_id", "scan_id"]
        )
        op.create_index(
            "ix_coverage_ledger_status",
            "coverage_ledger",
            ["tenant_id", "scan_id", "status"],
        )
    _enable_rls("coverage_ledger")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in _TABLES:
            op.execute(f'DROP POLICY IF EXISTS {_POLICY} ON "{table}"')
    if _has_table("coverage_ledger"):
        op.drop_index("ix_coverage_ledger_status", table_name="coverage_ledger")
        op.drop_index("ix_coverage_ledger_scan", table_name="coverage_ledger")
        op.drop_table("coverage_ledger")
