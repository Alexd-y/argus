"""Regression: ``_upsert_report_object`` must collapse to one row per
(report_id, format, document) even across successive upserts in a single
``autoflush=False`` transaction (db/session.py runs with autoflush disabled).

The Ragnarøk render-once path (F1.2) first writes the legacy per-format objects
(json/pdf/html/md/csv, document='full_report') and then the nine-file bundle,
whose ``full_report`` json/pdf/html/md/csv land on the SAME tuples. Before the
fix the bundle upsert's SELECT could not see the still-pending legacy rows (no
autoflush), so it INSERTed duplicates and the migration-085 unique index
rejected the whole commit with a UniqueViolationError — the pipeline failed and
stored nothing. The helper now flushes before its SELECT so the second upsert
finds and overwrites the first.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("JWT_SECRET", "test-secret")

import pytest
from sqlalchemy import String, cast, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from src.db.models import ReportObject
from src.reports.report_pipeline import _upsert_report_object

_RID = "11111111-1111-1111-1111-111111111111"
_SID = "22222222-2222-2222-2222-222222222222"
_TID = "00000000-0000-0000-0000-000000000001"


@pytest.fixture
async def session():
    # StaticPool keeps the one in-memory DB across connections; FK enforcement is
    # left OFF (no PRAGMA event) so report_objects can stand alone without its
    # tenants/scans/reports parents. The UniqueConstraint still creates a live
    # unique index, which is what this test exercises.
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(ReportObject.__table__.create)
    sm = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with sm() as s:
        yield s
    await engine.dispose()


async def _rows_for(s, fmt: str, document: str) -> list[ReportObject]:
    res = await s.execute(
        select(ReportObject).where(
            cast(ReportObject.report_id, String) == _RID,
            ReportObject.format == fmt,
            ReportObject.document == document,
        )
    )
    return list(res.scalars().all())


@pytest.mark.asyncio
async def test_second_upsert_same_tuple_overwrites_not_duplicates(session):
    """Legacy json/full_report then bundle json/full_report -> one row, bundle key."""
    await _upsert_report_object(
        session,
        tenant_id=_TID,
        scan_id=_SID,
        report_id=_RID,
        fmt="json",
        object_key="legacy/report.json",
        size_bytes=10,
        document="full_report",
    )
    # No explicit flush here: the helper must handle the autoflush=False gap.
    await _upsert_report_object(
        session,
        tenant_id=_TID,
        scan_id=_SID,
        report_id=_RID,
        fmt="json",
        object_key="bundle/report.json",
        size_bytes=20,
        document="full_report",
    )
    await session.commit()  # the migration-085 unique index would reject a dup here

    rows = await _rows_for(session, "json", "full_report")
    assert len(rows) == 1
    assert rows[0].object_key == "bundle/report.json"
    assert rows[0].size_bytes == 20


@pytest.mark.asyncio
async def test_distinct_documents_same_format_coexist(session):
    """The three customer documents share (report_id, 'pdf') and must NOT collapse."""
    for doc, key in (
        ("fix_actions", "bundle/fix-actions.pdf"),
        ("executive_summary", "bundle/executive-summary.pdf"),
        ("full_report", "bundle/full-report.pdf"),
    ):
        await _upsert_report_object(
            session,
            tenant_id=_TID,
            scan_id=_SID,
            report_id=_RID,
            fmt="pdf",
            object_key=key,
            size_bytes=1,
            document=doc,
        )
    await session.commit()

    res = await session.execute(
        select(ReportObject).where(
            cast(ReportObject.report_id, String) == _RID,
            ReportObject.format == "pdf",
        )
    )
    pdfs = list(res.scalars().all())
    assert len(pdfs) == 3
    assert {p.document for p in pdfs} == {"fix_actions", "executive_summary", "full_report"}
