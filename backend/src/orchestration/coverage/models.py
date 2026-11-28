"""SQLAlchemy row for the coverage ledger (S3, tenant-owned, RLS).

House style (see ``src.db.models``): manual ``id`` / ``tenant_id`` / timestamps,
``String(36)`` UUIDs (never native pg UUID), no ``relationship()``, no mixin.
JSONB columns use the sqlite variant for the aiosqlite alembic smoke test.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from src.db.models import Base, gen_uuid


class CoverageLedgerEntry(Base):
    """One {asset/endpoint/trust-boundary/input-surface} x check-class coverage unit."""

    __tablename__ = "coverage_ledger"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )

    #: asset | endpoint | trust_boundary | input_surface
    unit_kind: Mapped[str] = mapped_column(String(20), nullable=False)
    #: the concrete unit reference (host/url/boundary name/param) — never a secret.
    unit_ref: Mapped[str] = mapped_column(Text, nullable=False)
    #: the vulnerability / check class applied to the unit.
    check_class: Mapped[str] = mapped_column(String(40), nullable=False)
    #: unchecked | checked | gap
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="unchecked", server_default=text("'unchecked'")
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        Index("ix_coverage_ledger_scan", "tenant_id", "scan_id"),
        Index("ix_coverage_ledger_status", "tenant_id", "scan_id", "status"),
    )
