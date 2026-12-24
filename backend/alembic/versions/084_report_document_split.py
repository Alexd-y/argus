"""084 — report document split (Ragnarøk report suite §1).

Each tier is now rendered as three human-facing documents (Fix Actions,
Executive Summary, Full Report) in addition to the machine formats. Add a
nullable ``document`` column to ``reports`` and ``report_objects`` so a stored
artifact can be addressed by (tier, document, format). Existing rows are
backfilled to ``full_report`` (the pre-split single document). Nullable +
server_default keep legacy inserts working.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "084"
down_revision: str | None = "083"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DEFAULT = "full_report"


def _columns(table: str) -> set[str]:
    insp = sa.inspect(op.get_bind())
    if table not in insp.get_table_names():
        return set()
    return {c["name"] for c in insp.get_columns(table)}


def _add_document(table: str) -> None:
    if not _columns(table):  # table absent (fresh/partial DB) — nothing to alter
        return
    if "document" in _columns(table):
        return
    op.add_column(
        table,
        sa.Column(
            "document",
            sa.String(length=32),
            nullable=True,
            server_default=sa.text(f"'{_DEFAULT}'"),
        ),
    )
    # Backfill existing rows to the pre-split single document.
    op.execute(
        sa.text(f"UPDATE {table} SET document = :d WHERE document IS NULL").bindparams(d=_DEFAULT)
    )


def upgrade() -> None:
    _add_document("reports")
    _add_document("report_objects")


def _drop_document(table: str) -> None:
    if "document" in _columns(table):
        op.drop_column(table, "document")


def downgrade() -> None:
    _drop_document("report_objects")
    _drop_document("reports")
