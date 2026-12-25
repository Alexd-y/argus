"""089 — attack-chain state (§9.3, plan 2026-12-22).

One row per chain-builder step. The chain tree (chain_id groups a tree,
parent_id branches it) persists across worker restarts so an emergent chain
survives interruption — this is also the persistent todolist ARTEX reuses.
Each row carries the step contract (hypothesis/tool/payload/expected_evidence/
fallback/mitre_technique/depth) as JSON plus the queryable projections
(phase, depth, mitre_technique, status) the report and heat-map need.
Tenant-scoped with FORCE row-level security, consistent with the other
tenant tables (075 artifact_ledger / 088 payload_generation_cache pattern).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "089"
down_revision: str | None = "088"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "chain_steps"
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
                nullable=False,
            ),
            # Groups the steps of one chain; several chains may coexist per scan.
            sa.Column("chain_id", sa.String(length=36), nullable=False),
            # Tree branching: NULL = chain root; otherwise the parent step id.
            sa.Column(
                "parent_id",
                sa.String(length=36),
                sa.ForeignKey(f"{_TABLE}.id", ondelete="CASCADE"),
                nullable=True,
            ),
            # Originating template id (config/chains/*.yaml); NULL = emergent.
            sa.Column("template_id", sa.String(length=64), nullable=True),
            # Kill-chain phase slug: recon | initial_access | foothold |
            # privesc | lateral | persistence | objective | custom.
            sa.Column("phase", sa.String(length=32), nullable=False),
            sa.Column("depth", sa.Integer(), nullable=False, server_default="0"),
            # Step contract JSON (§9.1): {hypothesis, tool, payload,
            # expected_evidence, fallback, mitre_technique, depth}.
            sa.Column("step", _JSON, nullable=False),
            # Promoted projection of step.mitre_technique for heat-maps.
            sa.Column("mitre_technique", sa.String(length=32), nullable=True),
            # planned | running | done | failed | skipped.
            sa.Column("status", sa.String(length=32), nullable=False),
            # Primary evidence produced by this step (findings.id); opaque-safe.
            sa.Column(
                "evidence_id",
                sa.String(length=36),
                sa.ForeignKey("findings.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column("error", sa.String(length=512), nullable=True),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                server_default=sa.text("now()"),
                nullable=False,
            ),
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                server_default=sa.text("now()"),
                nullable=False,
            ),
        )
        op.create_index("ix_chain_steps_scan_id", _TABLE, ["scan_id"])
        op.create_index("ix_chain_steps_chain_id", _TABLE, ["chain_id"])
        op.create_index("ix_chain_steps_parent_id", _TABLE, ["parent_id"])
        op.create_index("ix_chain_steps_scan_status", _TABLE, ["scan_id", "status"])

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
        op.drop_index("ix_chain_steps_scan_status", table_name=_TABLE)
        op.drop_index("ix_chain_steps_parent_id", table_name=_TABLE)
        op.drop_index("ix_chain_steps_chain_id", table_name=_TABLE)
        op.drop_index("ix_chain_steps_scan_id", table_name=_TABLE)
        op.drop_table(_TABLE)