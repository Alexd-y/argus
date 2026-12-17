"""085 — unique (report_id, format, document) on report_objects (Ragnarøk §1 / F1.2).

Migration 084 added the ``document`` column; the render-once-store pipeline now
writes one object per (report_id, format, document), so the three customer
documents (Fix Actions / Executive Summary / Full Report) no longer collide on a
shared (report_id, format). Enforce that identity at the DB level with a unique
index, after collapsing any pre-split duplicate rows (NULL document is first
backfilled to 'full_report', matching 084). Guarded/idempotent so it is safe on
fresh, partial and already-migrated databases.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "085"
down_revision: str | None = "084"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "report_objects"
_INDEX = "uq_report_objects_report_format_document"
_DEFAULT = "full_report"


def _has_table(table: str) -> bool:
    return table in sa.inspect(op.get_bind()).get_table_names()


def _has_index(table: str, name: str) -> bool:
    if not _has_table(table):
        return False
    return any(ix["name"] == name for ix in sa.inspect(op.get_bind()).get_indexes(table))


def upgrade() -> None:
    if not _has_table(_TABLE):  # fresh/partial DB — nothing to constrain yet
        return
    # Normalise NULL document (defensive; 084 already backfilled).
    op.execute(
        sa.text(f"UPDATE {_TABLE} SET document = :d WHERE document IS NULL").bindparams(d=_DEFAULT)
    )
    # Collapse pre-existing duplicates so the unique index can be created: keep the
    # newest row per (report_id, format, document), delete the rest. Portable SQL
    # (works on Postgres and SQLite): delete rows that are not the max(created_at,id)
    # within their key group.
    op.execute(
        sa.text(
            f"""
            DELETE FROM {_TABLE}
            WHERE id NOT IN (
                SELECT keep_id FROM (
                    SELECT id AS keep_id,
                           ROW_NUMBER() OVER (
                               PARTITION BY report_id, format, document
                               ORDER BY created_at DESC, id DESC
                           ) AS rn
                    FROM {_TABLE}
                ) ranked
                WHERE rn = 1
            )
            """
        )
    )
    if not _has_index(_TABLE, _INDEX):
        op.create_index(
            _INDEX, _TABLE, ["report_id", "format", "document"], unique=True
        )


def downgrade() -> None:
    if _has_index(_TABLE, _INDEX):
        op.drop_index(_INDEX, table_name=_TABLE)
