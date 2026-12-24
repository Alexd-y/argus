"""083 — integration_credentials table (admin /admin/system encrypted secret store).

Platform-GLOBAL (not tenant-scoped) API keys/secrets an operator enters in the
admin console. ``value_encrypted`` is a Fernet token (src.integrations.secret_crypto);
``key_name`` is the environment variable name the runtime reads. No RLS: this is a
global table, guarded at the admin-API layer (require_admin_mfa_passed), never
exposed on the tenant data plane.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "083"
down_revision: str | None = "082"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "integration_credentials"


def _has_table(name: str) -> bool:
    return name in sa.inspect(op.get_bind()).get_table_names()


def upgrade() -> None:
    if _has_table(_TABLE):
        return
    op.create_table(
        _TABLE,
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("key_name", sa.String(length=120), nullable=False),
        sa.Column("value_encrypted", sa.Text(), nullable=False),
        sa.Column(
            "enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("updated_by", sa.String(length=255), nullable=True),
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
    op.create_index(
        "ix_integration_credentials_key_name",
        _TABLE,
        ["key_name"],
        unique=True,
    )


def downgrade() -> None:
    if _has_table(_TABLE):
        op.drop_index("ix_integration_credentials_key_name", table_name=_TABLE)
        op.drop_table(_TABLE)
