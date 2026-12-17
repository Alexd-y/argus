"""086 — FORCE ROW LEVEL SECURITY on every ENABLE-only tenant-scoped table (C11).

Revision ID: 086
Revises: 085
Create Date: 2026-12-14

C11 remediation / backstop. Migration 052 (SEC-002) forced RLS on an explicit,
evidence-based list of core tenant-scoped tables, closing the owner-bypass gap
for everything created up to migration 037. The audit's residual C11 concern:
any tenant-scoped table added *after* 052 that reaches production with only
``ENABLE ROW LEVEL SECURITY`` — and without a matching ``FORCE`` — is still
bypassable by the table-owner role the application connects as (``argus``), so
its tenant isolation collapses to app-layer ``WHERE tenant_id`` filters alone.

Rather than chase individual tables (which drifts the moment a new migration
lands), this migration generalises 052's guarded ``DO`` block to the *whole*
schema: it forces RLS on every table that (a) currently has RLS enabled,
(b) is not already forced, and (c) has at least one policy. Guard (c) is
critical — forcing RLS on a policy-less table denies all access, including the
owner, and would break the app; such a table's real defect is a *missing
policy*, which is out of scope here and must be fixed separately.

The pass is idempotent: tables 052 already forced are skipped (already forced),
and re-running finds nothing to do. It is therefore safe to keep in the chain
permanently as a backstop that also catches future ENABLE-only tables.

OPERATIONAL PRECONDITION (same as 052): under FORCE, every read/write — including
Celery workers, beat, and data migrations — MUST set ``app.current_tenant_id``
(via ``set_session_tenant`` / ``SET LOCAL``) or rows become invisible and
INSERTs fail the ``WITH CHECK``. 052's checklist already validated the core
paths; any table newly caught here must be validated the same way on staging
before promoting to prod.

On SQLite (smoke round-trip tests) RLS is unsupported, so upgrade/downgrade are
no-ops and the migration round-trips cleanly (matches the 045 / 052 pattern).

Downgrade is intentionally a no-op: this is a security-hardening backstop with
no hardcoded table list, so it cannot precisely identify which tables it forced,
and un-forcing them would re-open the owner-bypass this migration exists to
close. (052 can reverse its own explicit list; this generalised pass cannot.)
"""

from collections.abc import Sequence

from alembic import op

revision: str = "086"
down_revision: str | None = "085"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    op.execute("""
        DO $$
        DECLARE
            r record;
        BEGIN
            FOR r IN
                SELECT c.relname
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = current_schema()
                  AND c.relkind = 'r'
                  AND c.relrowsecurity = true
                  AND c.relforcerowsecurity = false
                  AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)
            LOOP
                EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r.relname);
                RAISE NOTICE 'C11: FORCED RLS on %', r.relname;
            END LOOP;
        END
        $$;
        """)


def downgrade() -> None:
    # Intentional no-op — see module docstring. Un-forcing RLS would re-open the
    # owner-bypass this migration closes, and without a hardcoded table list we
    # cannot target precisely the tables this migration forced. Downgrading past
    # this revision leaves FORCE in place (a conservative, fail-safe direction).
    return
