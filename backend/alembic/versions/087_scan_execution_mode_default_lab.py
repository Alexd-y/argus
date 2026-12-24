"""scans.execution_mode column default production → lab_unrestricted (§5.12).

Only the column DEFAULT changes; existing rows keep their stored mode
(execution_mode is immutable once a scan starts). Non-postgresql dialects are
skipped — smoke/test DBs rely on the model-side default.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "087"
down_revision: str | None = "086"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _set_default(value: str) -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    insp = sa.inspect(bind)
    if "scans" not in insp.get_table_names():
        return
    op.alter_column(
        "scans",
        "execution_mode",
        existing_type=sa.String(length=32),
        existing_nullable=False,
        server_default=sa.text(f"'{value}'"),
    )


def upgrade() -> None:
    _set_default("lab_unrestricted")


def downgrade() -> None:
    _set_default("production")
