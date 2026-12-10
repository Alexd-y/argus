"""SQLAlchemy models — tenants, users, targets, scans, findings, reports, audit_logs, etc."""

import uuid
from datetime import datetime
from typing import Any, Final, Literal

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, validates

from src.owasp_top10_2025 import findings_owasp_category_check_sql

#: Closed taxonomy for ``Tenant.pdf_archival_format`` (B6-T02 / T48 / D-4).
#: Mirrored verbatim in the Alembic 029 ``CHECK`` constraint and the admin
#: ``TenantPatch`` Pydantic schema. A single source of truth keeps the three
#: layers in lock-step.
PdfArchivalFormat = Literal["standard", "pdfa-2u"]
PDF_ARCHIVAL_FORMAT_VALUES: Final[tuple[PdfArchivalFormat, ...]] = (
    "standard",
    "pdfa-2u",
)
PDF_ARCHIVAL_FORMAT_DEFAULT: Final[PdfArchivalFormat] = "standard"

# PK/FK ids: VARCHAR(36) per Alembic 001 — ORM must use String(36), not dialect UUID, or UPDATEs get
# ::uuid binds and Postgres raises: operator does not exist (character varying = uuid).


def gen_uuid() -> str:
    """Generate UUID string for default."""
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    """Base for all models."""

    type_annotation_map = {
        str: String(255),
    }


class Tenant(Base):
    """Tenant — top-level isolation."""

    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    #: When true, tenant may call scan findings SARIF/JUnit export routes (T04).
    exports_sarif_junit_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    #: Optional override — max API/MCP requests per minute (null = platform default).
    rate_limit_rpm: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: Optional hostname/path patterns blocked from in-scope scanning (null = default policy).
    scope_blacklist: Mapped[list[Any] | None] = mapped_column(JSONB, nullable=True)
    #: Optional data retention override in days (null = platform default).
    retention_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: PDF archival format selector (B6-T02 / T48 / D-4).
    #:
    #: ``'standard'`` (default) keeps the existing WeasyPrint / legacy LaTeX
    #: render path. ``'pdfa-2u'`` opts the tenant into PDF/A-2u archival
    #: rendering — see ``backend/src/reports/generators.py`` for precedence
    #: rules and ``backend/templates/reports/_latex/_preamble/pdfa.tex.j2``
    #: for the preamble injection.
    #:
    #: Mirrored by the Alembic 029 ``CHECK`` constraint on the same column.
    pdf_archival_format: Mapped[PdfArchivalFormat] = mapped_column(
        String(16),
        nullable=False,
        default=PDF_ARCHIVAL_FORMAT_DEFAULT,
        server_default=PDF_ARCHIVAL_FORMAT_DEFAULT,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "pdf_archival_format IN ('standard', 'pdfa-2u')",
            name="ck_tenants_pdf_archival_format",
        ),
    )

    @validates("pdf_archival_format")
    def _validate_pdf_archival_format(self, _key: str, value: object) -> PdfArchivalFormat:
        """Reject taxonomy violations at the ORM layer.

        SQLAlchemy ``@validates`` fires on attribute assignment, *before* the
        DB roundtrip. We surface a clean ``ValueError`` here so a misuse from
        Python code (e.g. seed scripts, fixtures) fails fast with a readable
        message — without depending on the dialect-specific CHECK constraint
        violation that Postgres / SQLite would otherwise return.
        """
        if value not in PDF_ARCHIVAL_FORMAT_VALUES:
            allowed = ", ".join(repr(v) for v in PDF_ARCHIVAL_FORMAT_VALUES)
            raise ValueError(f"pdf_archival_format must be one of {{{allowed}}}, got {value!r}")
        return value  # type: ignore[return-value]


class User(Base):
    """User — belongs to tenant."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (Index("ix_users_tenant_email", "tenant_id", "email", unique=True),)


class Subscription(Base):
    """Subscription — plan, limits, billing per tenant."""

    __tablename__ = "subscriptions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    plan: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(String(50), nullable=False)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class ScanQuota(Base):
    """Per-tenant scan quota (Block 4.6): monthly included scans + bonus credits."""

    __tablename__ = "scan_quotas"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    tier: Mapped[str] = mapped_column(String(20), nullable=False, default="free")
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_this_period: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    bonus_credits: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    bonus_used_this_period: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    stripe_customer_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    stripe_subscription_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class Target(Base):
    """Target — scan target, tenant-scoped."""

    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    scope_config: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Scan(Base):
    """Scan — tenant-scoped."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    target_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="SET NULL"), nullable=True
    )
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    status: Mapped[str] = mapped_column(String(50), default="pending")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    phase: Mapped[str] = mapped_column(String(50), default="init")
    #: Human-readable reason a scan ended in ``status="failed"`` (timeout,
    #: phase error, lease required). Null while the scan is healthy. Surfaced via
    #: ``GET /scans/:id`` so the UI can show *why* a scan failed instead of a
    #: generic fallback message.
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    options: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    #: quick | standard | deep (Strix-style scan *depth*, not execution_mode).
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    scan_mode: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="standard",
        server_default=text("'standard'"),
    )
    #: Immutable execution profile: production | lab_unrestricted | quick.
    #: Distinct from ``scan_mode`` (depth). Default production for backward compatibility.
    execution_mode: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="production",
        server_default=text("'production'"),
    )
    #: Wall-clock deadline for Quick scans; null for production / lab.
    deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: compact | balanced | extended when execution_mode=quick; otherwise null.
    quick_profile: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: Canonical external scan profile: quick | light | deep. Null for legacy scans
    #: created before the Profile Resolver (backward compatible).
    scan_profile: Mapped[str | None] = mapped_column(String(16), nullable=True)
    #: Mirror of the resolved internal scan_mode (for analytics / idempotent resume).
    resolved_scan_mode: Mapped[str | None] = mapped_column(String(20), nullable=True)
    #: Resolved nuclei profile id (quick-default | vuln_default | lab_unrestricted).
    nuclei_profile: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: Engagement + LAB lease bindings (deep profile only).
    engagement_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    lab_lease_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    #: Profile Resolver version + report snapshot schema version.
    profile_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    report_snapshot_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cost_summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    last_heartbeat: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_scans_tenant_status", "tenant_id", "status"),
        Index("ix_scans_tenant_created", "tenant_id", "created_at"),
        Index("ix_scans_tenant_execution_mode", "tenant_id", "execution_mode"),
    )


class ScanSchedule(Base):
    """Operator-managed recurring scan schedule — tenant-scoped (T32 / ARG-056).

    Data-layer foundation for Cycle 6 Batch 4 scheduled scans. Business logic
    (CRUD endpoints, RedBeat reconciliation, maintenance-window evaluation)
    lives in T33/T34 and intentionally does not reach this model.
    """

    __tablename__ = "scan_schedules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    #: Operator-visible label — unique per tenant.
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    #: 5-field cron expression; T34 validates with croniter before persist.
    cron_expression: Mapped[str] = mapped_column(String(64), nullable=False)
    #: Absolute URL of the scan target; T33 validates against tenant scope.
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    #: quick | standard | deep — matches ``Scan.scan_mode`` taxonomy.
    scan_mode: Mapped[str] = mapped_column(String(50), nullable=False)
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    #: Optional cron window during which firings are suppressed (null = always on).
    maintenance_window_cron: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_scan_schedules_tenant_name"),
        Index("ix_scan_schedules_tenant_enabled", "tenant_id", "enabled"),
        Index("ix_scan_schedules_next_run_at", "next_run_at"),
    )

    def __repr__(self) -> str:  # pragma: no cover — debug aid only
        return (
            f"<ScanSchedule id={self.id!r} tenant_id={self.tenant_id!r} "
            f"name={self.name!r} enabled={self.enabled!r}>"
        )


class WebhookDlqEntry(Base):
    """Webhook DLQ entry — one failed-after-retry delivery (T37 / ARG-053).

    Persistent dead-letter store for webhook deliveries that exhausted the
    retry budget inside ``NotifierBase.send_with_retry``. Backs the
    ``/admin/webhooks/dlq`` admin surface (T39) and the daily
    ``argus.notifications.webhook_dlq_replay`` Celery beat task (T40).

    Idempotency key: ``(tenant_id, adapter_name, event_id)`` — re-enqueueing
    the same logical delivery is a no-op (UNIQUE violation surfaces as a
    silent merge in the DAO layer T38).

    The target URL is never persisted in clear; ``target_url_hash`` stores
    ``hash_target(url)`` from
    ``backend/src/mcp/services/notifications/_base.py``.
    """

    __tablename__ = "webhook_dlq_entries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    adapter_name: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    event_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_url_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    last_error_code: Mapped[str] = mapped_column(String(64), nullable=False)
    last_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    attempt_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    replayed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    abandoned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    abandoned_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "adapter_name",
            "event_id",
            name="uq_webhook_dlq_tenant_adapter_event",
        ),
        Index(
            "ix_webhook_dlq_tenant_status",
            "tenant_id",
            "abandoned_at",
            "replayed_at",
        ),
        Index("ix_webhook_dlq_created_at", "created_at"),
    )


class ScanStep(Base):
    """Scan step — sub-step of a scan."""

    __tablename__ = "scan_steps"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    step_name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(50), default="pending")
    order_index: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class ScanEvent(Base):
    """Scan event — event log for scan (SSE source)."""

    __tablename__ = "scan_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    event: Mapped[str] = mapped_column(String(100), nullable=False)
    phase: Mapped[str] = mapped_column(String(50), nullable=True)
    progress: Mapped[int] = mapped_column(Integer, nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=True)
    data: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    duration_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (Index("ix_scan_events_scan_created", "scan_id", "created_at"),)


class ScanTimeline(Base):
    """Scan timeline — ordered entries for report."""

    __tablename__ = "scan_timeline"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    phase: Mapped[str] = mapped_column(String(50), nullable=False)
    order_index: Mapped[int] = mapped_column(Integer, default=0)
    entry: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Asset(Base):
    """Asset — discovered assets (subdomains, ports, tech)."""

    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    asset_type: Mapped[str] = mapped_column(String(100), nullable=False)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    extra_data: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )  # metadata, renamed to avoid SA reserved
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Report(Base):
    """Report — scan report, tenant-scoped."""

    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    target: Mapped[str] = mapped_column(String(2048), nullable=False)
    tier: Mapped[str] = mapped_column(String(32), nullable=False, default="midgard")
    #: Which document this row represents when a tier is split into the three
    #: human-facing documents (fix_actions | executive_summary | full_report).
    #: Customer bundle rows carry all three via ``report_metadata["documents"]`` and
    #: leave this at the ``full_report`` default; admin single-document rows set it.
    document: Mapped[str | None] = mapped_column(
        String(32), nullable=True, server_default=text("'full_report'")
    )
    generation_status: Mapped[str] = mapped_column(String(32), nullable=False, default="ready")
    template_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    prompt_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: Sanitized short message for operators only; no tracebacks or raw exception text.
    last_error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_formats: Mapped[list[Any] | dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )
    #: Extension JSON; no secrets or PII; prefer an allowlisted key set at API boundaries.
    report_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    technologies: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    parent_report_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("reports.id", ondelete="SET NULL"), nullable=True
    )
    assigned_to: Mapped[str | None] = mapped_column(String(100), nullable=True)
    compliance_tags: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_reports_tenant_target_created", "tenant_id", "target", "created_at"),
        Index("ix_reports_scan_tier", "scan_id", "tier"),
        Index("ix_reports_parent_report_id", "parent_report_id"),
    )


class Finding(Base):
    """Finding — vulnerability finding, tenant-scoped."""

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    report_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("reports.id", ondelete="CASCADE"), nullable=True
    )
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    cwe: Mapped[str] = mapped_column(String(20), nullable=True)
    cvss: Mapped[float] = mapped_column(Float, nullable=True)
    #: OWASP Top 10:2025 short id (``A01``…``A10``); see ``src/owasp_top10_2025.py``.
    owasp_category: Mapped[str | None] = mapped_column(String(8), nullable=True)
    proof_of_concept: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    #: confirmed | likely | possible | advisory (T4).
    confidence: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="likely",
        server_default=text("'likely'"),
    )
    #: observed | tool_output | version_match | cve_correlation | threat_model_inference (T4).
    evidence_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    evidence_refs: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    reproducible_steps: Mapped[str | None] = mapped_column(Text, nullable=True)
    applicability_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    adversarial_score: Mapped[float | None] = mapped_column(Float, nullable=True, default=None)
    #: unique | duplicate | unchecked (Strix-style LLM dedup).
    dedup_status: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True,
        default="unchecked",
        server_default=text("'unchecked'"),
    )
    false_positive: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    false_positive_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_tier: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
        comment="1=INFORMATIONAL, 2=SUSPECTED, 3=CONFIRMED, 4=EXPLOITED",
    )
    payload_attempted: Mapped[list[Any] | None] = mapped_column(JSONB, nullable=True)
    payload_successful: Mapped[list[Any] | None] = mapped_column(JSONB, nullable=True)
    taint_path: Mapped[list[Any] | None] = mapped_column(JSONB, nullable=True)
    code_location: Mapped[str | None] = mapped_column(String(500), nullable=True)
    exploit_demonstrated: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)
    exploit_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(100), nullable=True)
    fingerprint_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    hypothesis: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    provenance: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    #: ISO 27001 / SOC 2 control mappings (Block 4.2): list of
    #: {framework, control_id, control_name}. Populated by framework_mapping.
    compliance: Mapped[list[Any] | None] = mapped_column(JSONB, nullable=True)
    #: Canonical taxonomy axes (single source of truth in
    #: ``src/findings/taxonomy.py``). Additive & nullable so legacy rows keep
    #: their semantics; readers derive the value from ``confidence`` /
    #: ``status`` / ``false_positive`` when NULL. These are STRICTLY separate
    #: from ``severity`` (impact).
    #: vulnerability | hardening | informational.
    record_kind: Mapped[str | None] = mapped_column(String(20), nullable=True)
    #: confirmed | suspected | inconclusive | rejected (evidence strength).
    validation: Mapped[str | None] = mapped_column(String(20), nullable=True)
    #: open | fixed | accepted_risk | false_positive (operational state).
    lifecycle: Mapped[str | None] = mapped_column(String(20), nullable=True)
    #: P0–P4 fix-queue ordering (distinct from severity).
    remediation_priority: Mapped[str | None] = mapped_column(String(4), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_findings_scan_id", "scan_id"),
        Index("ix_findings_report_id", "report_id"),
        CheckConstraint(findings_owasp_category_check_sql(), name="ck_findings_owasp_category"),
    )


class SeverityAssessment(Base):
    """Provenance record for *one* severity opinion about a finding.

    A finding can accrue several severity assessments over its life — the
    tool's native rating, a CVSS-vector computation, an EPSS/KEV-adjusted
    view, and analyst manual overrides. Rather than silently overwriting
    ``Finding.severity`` (destroying the audit trail and making the same data
    yield different numbers depending on write order), every opinion is
    persisted here with its method, source, policy version and rationale. The
    *effective* severity is selected deterministically from these rows by
    :func:`src.findings.severity_assessment.select_effective_assessment`.
    Tenant-scoped; RLS applies.
    """

    __tablename__ = "severity_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    #: How this opinion was formed — matches ``AssessmentMethod`` values
    #: (cvss_v3 | tool_native | heuristic | epss_adjusted | manual_override …).
    method: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Canonical severity band assigned by THIS assessment.
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(100), nullable=True)
    #: Free-form origin ref: CVE id, tool run id, analyst handle, rule id.
    source_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: Version of the scoring policy that produced this opinion (reproducibility).
    policy_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Evidence pointers (list of evidence ids / S3 keys).
    evidence_ref: Mapped[list[Any] | None] = mapped_column(JSONB, nullable=True)
    #: The assessment id this one supersedes (chain of revisions).
    supersedes: Mapped[str | None] = mapped_column(String(36), nullable=True)
    #: Assessment ids this opinion is known to conflict with (different band).
    conflicts_with: Mapped[list[Any] | None] = mapped_column(JSONB, nullable=True)
    is_manual_override: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    #: Manual-override audit trail (author / reason). ``created_at`` records time.
    override_author: Mapped[str | None] = mapped_column(String(120), nullable=True)
    override_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_severity_assessments_finding_id", "finding_id"),
        Index("ix_severity_assessments_tenant_id", "tenant_id"),
    )


class FindingNote(Base):
    """Operator note attached to a finding (tenant-scoped)."""

    __tablename__ = "finding_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    author: Mapped[str] = mapped_column(String(255), nullable=False, default="system")
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (Index("ix_finding_notes_finding_id", "finding_id"),)


class ToolRun(Base):
    """Tool run — tool execution record; input, output, object_key."""

    __tablename__ = "tool_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    tool_name: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(50), default="pending")
    input_params: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    output_raw: Mapped[str] = mapped_column(Text, nullable=True)
    output_object_key: Mapped[str] = mapped_column(String(512), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Evidence(Base):
    """Evidence — PoC files; object_key points to MinIO."""

    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    # Wave 2 (R-5.3.1): raw tool-run evidence exists before any finding, so
    # finding_id is nullable; the natural owner is tool_run_id.
    finding_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=True
    )
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=True)
    description: Mapped[str] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Evidence-contract fields (R-7.1), prepared for waves 2–3. All nullable so
    # existing rows stay valid. Populated by the evidence pipeline (wave 2) and
    # the negative-control / repeatability gates (wave 3); content_type above
    # already covers "content type".
    #: EvidenceKind value (raw_output | diff | screenshot | har | pcap | …).
    kind: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: Checksum algorithm + lowercase-hex value over the stored object.
    checksum_algorithm: Mapped[str | None] = mapped_column(String(20), nullable=True)
    checksum_value: Mapped[str | None] = mapped_column(String(128), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    #: Producing tool run (wave 2: evidence's natural owner) + tool identity/version.
    tool_run_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("tool_runs.id", ondelete="SET NULL"), nullable=True
    )
    tool_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tool_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: Negative-control marker + link to the paired positive observation (wave 3).
    is_negative_control: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    paired_evidence_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    #: Repeatability attempt number (wave 3).
    repro_attempt: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: Whether secret redaction was applied before storing the object.
    redaction_applied: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    #: Artifact-ledger accounting state (unprocessed | presented | excluded; wave 4).
    ledger_state: Mapped[str | None] = mapped_column(String(32), nullable=True)

    __table_args__ = (Index("ix_evidence_tool_run_id", "tool_run_id"),)


class EvidenceManifest(Base):
    """Per-scan evidence-base manifest (wave 2, R-5.6.2 / R-7.3).

    A tamper-evident summary formed at scan completion: the root hash over the
    deterministically-sorted evidence checksums, the artifact count + total
    size, and a link to the audit event that recorded its formation. The
    integrity-check command recomputes the root hash from storage and compares.
    """

    __tablename__ = "evidence_manifests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    #: SHA-256 (lowercase hex) over the sorted "object_key:sha256" lines.
    root_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_size_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    #: Link to the audit event recording manifest formation (R-5.6.2).
    audit_event_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (Index("ix_evidence_manifests_scan_id", "scan_id"),)


class AuditLog(Base):
    """Audit log — append-only, immutable. No UPDATE/DELETE."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[str] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(100), nullable=True)
    resource_id: Mapped[str] = mapped_column(String(36), nullable=True)
    details: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_audit_logs_tenant_created", "tenant_id", "created_at"),
        {"comment": "Append-only. RLS and triggers prevent UPDATE/DELETE."},
    )


class Policy(Base):
    """Policy — policy config (approval gates, scope)."""

    __tablename__ = "policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    policy_type: Mapped[str] = mapped_column(String(100), nullable=False)
    config: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class UsageMetering(Base):
    """Usage metering — usage metrics (scans, tokens, etc.)."""

    __tablename__ = "usage_metering"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    metric_type: Mapped[str] = mapped_column(String(100), nullable=False)
    value: Mapped[int] = mapped_column(Integer, nullable=False)
    extra_data: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )  # metadata, renamed to avoid SA reserved
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class ProviderConfig(Base):
    """Provider config — LLM provider config per tenant."""

    __tablename__ = "provider_configs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    provider_key: Mapped[str] = mapped_column(String(100), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    config: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class ProviderHealth(Base):
    """Provider health — provider status, last check."""

    __tablename__ = "provider_health"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    provider_key: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(50), nullable=False)
    last_error: Mapped[str] = mapped_column(Text, nullable=True)
    last_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IntegrationCredential(Base):
    """Encrypted platform-level integration credential (admin /admin/system).

    GLOBAL (not tenant-scoped): the ``.env``-level API keys/secrets an operator
    enters in the admin console. ``value_encrypted`` is a Fernet token produced by
    :mod:`src.integrations.secret_crypto`; ``key_name`` is the environment variable
    name the runtime reads (e.g. ``OPENAI_API_KEY``). The runtime secret resolver
    prefers an enabled row here over ``os.environ`` so a saved key takes effect
    without a restart.
    """

    __tablename__ = "integration_credentials"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    key_name: Mapped[str] = mapped_column(
        String(120), nullable=False, unique=True, index=True
    )
    value_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class PhaseInput(Base):
    """Phase input — persisted phase input contracts."""

    __tablename__ = "phase_inputs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    phase: Mapped[str] = mapped_column(String(50), nullable=False)
    input_data: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class PhaseOutput(Base):
    """Phase output — persisted phase output contracts."""

    __tablename__ = "phase_outputs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    phase: Mapped[str] = mapped_column(String(50), nullable=False)
    output_data: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ReportObject(Base):
    """Report object — report artifacts in MinIO (PDF, HTML, etc.)."""

    __tablename__ = "report_objects"
    __table_args__ = (
        # F1.2 — one stored object per (report_id, format, document); the three
        # customer documents no longer collapse on a shared (report_id, format).
        # Mirrors Alembic migration 085.
        UniqueConstraint(
            "report_id", "format", "document",
            name="uq_report_objects_report_format_document",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    report_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("reports.id", ondelete="CASCADE"), nullable=False
    )
    format: Mapped[str] = mapped_column(String(48), nullable=False)
    #: Which of the three documents this object is (fix_actions | executive_summary
    #: | full_report). Machine formats (json/md/csv/xml) use ``full_report``.
    document: Mapped[str | None] = mapped_column(
        String(32), nullable=True, server_default=text("'full_report'")
    )
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ArtifactLedger(Base):
    """Per-artifact accounting ledger (Wave 4 / R-6.1.1 / R-6.1.2).

    One row per artifact a scan produced, recording whether it was ``presented`` in
    the report, ``excluded`` (with a closed-enum reason), or ``unprocessed`` (which
    blocks the release). Built at report-generation time by reconciling the stored
    artifacts (Evidence rows, tool-run outputs) against the canonical snapshot's
    references. ``object_key`` is retained for audit / de-dup only — it is never
    rendered into a client report (it is an internal storage path).
    """

    __tablename__ = "artifact_ledger"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    #: Nullable: the accounting is scan-scoped and survives report regeneration.
    report_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("reports.id", ondelete="CASCADE"), nullable=True
    )
    #: Opaque evidence id (no FK — tool-run outputs have no Evidence row).
    evidence_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    object_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    kind: Mapped[str | None] = mapped_column(String(32), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    #: Origin table: ``evidence`` | ``tool_run``.
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    tool_run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    #: unprocessed | presented | excluded.
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Closed-enum reason when excluded (duplicate|size_limit|tenant_policy|
    #: service_output|empty_artifact); NULL otherwise.
    exclusion_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    section_ref: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_artifact_ledger_scan_id", "scan_id"),
        Index("ix_artifact_ledger_report_id", "report_id"),
    )


class ReportShareLink(Base):
    """Time-limited share link for public report access."""

    __tablename__ = "report_share_links"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    report_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("reports.id", ondelete="CASCADE"), nullable=False
    )
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    token: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    viewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    view_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )

    __table_args__ = (
        Index("ix_report_share_links_token", "token", unique=True),
        Index("ix_report_share_links_report_id", "report_id"),
    )


class Screenshot(Base):
    """Screenshot — screenshot metadata; object_key, url_or_email."""

    __tablename__ = "screenshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    url_or_email: Mapped[str] = mapped_column(String(2048), nullable=True)
    content_type: Mapped[str] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AdminUser(Base):
    """Admin / operator account — cross-tenant by design (ISS-T20-003 Phase 1).

    This table is intentionally separate from :class:`User` (which is a
    tenant-scoped end-user with JWT credentials). AdminUser rows authenticate
    operators, admins, and super-admins of the ARGUS console itself; they are
    never end-users of a tenant, and they are NOT subject to tenant RLS — the
    super-admin role MUST be able to act across tenants for triage, emergency
    stop, and audit-log forensics.

    Password hashes are bcrypt at rest (rounds >= 12) and are produced
    out-of-band (operator workflow); the bootstrap path
    (``ADMIN_BOOTSTRAP_SUBJECT`` + ``ADMIN_BOOTSTRAP_PASSWORD_HASH``) only
    accepts a *pre-hashed* value so plaintext credentials never appear in the
    runtime environment, the audit log, or the Alembic chain.

    ``mfa_secret`` is a Phase 1 placeholder kept for backwards compatibility
    with deployments that already ran migrations 028–030. The Phase 2 (C7)
    MFA columns added by Alembic 032 are ``mfa_enabled``,
    ``mfa_secret_encrypted`` and ``mfa_backup_codes_hash`` — see
    :mod:`backend.src.auth.admin_mfa`.
    """

    __tablename__ = "admin_users"

    #: Canonical admin identifier (typically an email). PRIMARY KEY — there is
    #: exactly one row per admin subject across the entire deployment.
    subject: Mapped[str] = mapped_column(String(255), primary_key=True)
    #: bcrypt hash of the admin password (passlib format, rounds >= 12).
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    #: Closed taxonomy: operator | admin | super-admin (mirrors X-Admin-Role).
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Optional tenant pin for operator/admin roles. ``NULL`` = super-admin
    #: (cross-tenant authority).
    tenant_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    #: Legacy Phase 1 placeholder. Always ``NULL`` going forward — Phase 2
    #: stores the TOTP secret in the Fernet-encrypted ``mfa_secret_encrypted``
    #: column instead. Kept nullable so the 028–030 → 032 chain is additive.
    mfa_secret: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: C7-T01 — true once :func:`admin_mfa.confirm_enrollment` succeeds.
    #: Gates the second-factor challenge in :mod:`admin_auth`. Defaults to
    #: ``False`` so existing rows are non-MFA until explicitly enrolled.
    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false"), default=False
    )
    #: C7-T03 — UTC timestamp set when confirm_enrollment first flips mfa_enabled
    #: to True (Alembic 071). NULL for never-enrolled rows; surfaced by GET /status.
    mfa_enrolled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: C7-T01 — Fernet ciphertext of the base32 TOTP secret. Encryption key
    #: comes from ``Settings.admin_mfa_keyring`` (CSV of base64 keys, newest
    #: first). Plaintext NEVER hits disk and MUST NOT be logged. ``NULL``
    #: until ``enroll_totp`` runs.
    mfa_secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    #: C7-T01 — bcrypt hashes of one-time backup codes (cost ≥ 12). Issued
    #: 10 at a time by ``regenerate_backup_codes``; consumed atomically by
    #: ``consume_backup_code`` so a single code can never be redeemed twice.
    #: Postgres → ``TEXT[]``; SQLite (test/dev only) → JSON array.
    mfa_backup_codes_hash: Mapped[list[str] | None] = mapped_column(
        ARRAY(String).with_variant(JSON, "sqlite"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    #: Soft-delete marker. When non-NULL, ``verify_credentials`` MUST refuse
    #: the row even if the password matches — the operator was off-boarded.
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AdminSession(Base):
    """Authenticated admin/operator session — cross-tenant (ISS-T20-003 Phase 1).

    Backs the cookie-based admin session introduced as the canonical admin
    auth surface (Phase 1, dual-mode). Session IDs are CSPRNG-generated
    URL-safe base64 strings (~64 chars from ``secrets.token_urlsafe(48)``);
    they are random, opaque, and looked up via ``hmac.compare_digest`` to
    avoid timing oracles on the equality check.

    Cross-tenant by design — RLS is intentionally NOT enabled on this table.
    Sessions belong to operators, not tenants; the ``tenant_id`` column is
    a *role context* hint (matches ``admin_users.tenant_id``) and not a
    tenant-isolation key. Enforcing RLS here would silently break the
    super-admin login flow whose role is itself cross-tenant.

    ``ip_hash`` and ``user_agent_hash`` are sha256 fingerprints (no salt
    needed — they are non-PII surrogates of forensic value, not tenant-scoped
    metric labels). The raw IP / user-agent never hit the database.

    Sliding-window TTL: ``resolve_session`` extends ``expires_at`` and
    ``last_used_at`` to ``now() + ADMIN_SESSION_TTL_SECONDS`` on every
    successful resolution so an active operator never gets logged out
    mid-flow. ``revoked_at`` is tombstone-only — once set, the session is
    permanently invalid.
    """

    __tablename__ = "admin_sessions"

    #: At-rest hash ``HMAC-SHA256(ADMIN_SESSION_PEPPER, raw_token)``. Hex digest,
    #: 64 chars. PRIMARY KEY since Alembic 031 (C7-T07 / ISS-T20-003 Phase 2c).
    #:
    #: The raw CSPRNG token (``secrets.token_urlsafe(48)``) never persists —
    #: only its keyed digest does. A DB dump or read-only SQLi cannot be
    #: replayed without the (server-side, non-persisted) pepper. Equality is
    #: re-validated in the resolver via ``hmac.compare_digest`` so an
    #: ORM-cache or dialect quirk cannot turn a coincidental hit into a
    #: timing oracle.
    #:
    #: History: introduced as nullable + UNIQUE-indexed in Alembic 030
    #: (Cycle 6 / Batch 6). The legacy raw ``session_id`` PK column was
    #: dropped and ``session_token_hash`` promoted to PK in Alembic 031
    #: (Cycle 7 / C7-T07).
    session_token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    #: Admin subject (matches ``admin_users.subject``); kept denormalized so
    #: revocation lookups never need a join.
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    #: Closed taxonomy: operator | admin | super-admin.
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Optional tenant pin (matches admin_users.tenant_id; super-admin → NULL).
    tenant_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_used_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    #: sha256 fingerprint of the client IP at session creation (forensic only).
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    #: sha256 fingerprint of the User-Agent at session creation (forensic only).
    user_agent_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    #: Tombstone — set on logout, admin revoke, or password change. Once set,
    #: ``resolve_session`` MUST refuse the row.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: C7-T01 — timestamp of the most recent successful MFA challenge for
    #: this session. ``NULL`` means MFA has never been satisfied (or the
    #: subject is not MFA-enrolled). Compared against
    #: ``Settings.admin_mfa_reauth_window_seconds`` to gate sensitive
    #: actions; refreshed by :func:`admin_mfa.mark_session_mfa_passed`.
    mfa_passed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_admin_sessions_subject_revoked", "subject", "revoked_at"),
        Index("ix_admin_sessions_expires_at", "expires_at"),
    )


class AdminPasswordResetToken(Base):
    """One-time password-reset token for admin users (email verification).

    Created when an admin requests a password reset via
    ``POST /api/v1/auth/admin/request-reset``. The reset link carries a
    CSPRNG URL-safe token (looked up via HMAC-SHA256 hash, mirroring the
    admin_sessions pattern). A separate 6-digit OTP is also stored for the
    confirmation step, providing dual-channel verification.

    Cross-tenant table (no RLS) — the token is identified by its hash,
    not by tenant. Revoked/used tokens are tombstoned via ``used_at``.
    """

    __tablename__ = "admin_password_reset_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    subject: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    otp_code: Mapped[str] = mapped_column(String(6), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        Index("ix_admin_reset_tokens_subject", "subject"),
        Index("ix_admin_reset_tokens_expires_at", "expires_at"),
    )


# ===== Phase 1: Ingestion & Knowledge Graph =====


class Repo(Base):
    __tablename__ = "repos"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    provider: Mapped[str] = mapped_column(String(20), nullable=False)
    owner: Mapped[str] = mapped_column(String(255), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(512), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(255), default="main", server_default="main")
    clone_url: Mapped[str | None] = mapped_column(String(1024))
    web_url: Mapped[str | None] = mapped_column(String(1024))
    language: Mapped[str | None] = mapped_column(String(64))
    description: Mapped[str | None] = mapped_column(Text)
    private: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    archived: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    webhook_secret: Mapped[str | None] = mapped_column(String(255))
    size_kb: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class RepoArtifact(Base):
    __tablename__ = "repo_artifacts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repo_id: Mapped[str] = mapped_column(String(36), ForeignKey("repos.id", ondelete="CASCADE"))
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    artifact_type: Mapped[str] = mapped_column(
        String(32), default="source_code", server_default="source_code"
    )
    content_hash: Mapped[str] = mapped_column(String(64))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(32), default="webhook", server_default="webhook")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    parsed_info: Mapped[dict | None] = mapped_column(JSONB)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class KnowledgeNode(Base):
    __tablename__ = "knowledge_nodes"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repo_id: Mapped[str] = mapped_column(String(36), ForeignKey("repos.id", ondelete="CASCADE"))
    node_type: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str | None] = mapped_column(String(512))
    file_path: Mapped[str | None] = mapped_column(String(1024))
    line_start: Mapped[int | None] = mapped_column(Integer)
    line_end: Mapped[int | None] = mapped_column(Integer)
    language: Mapped[str | None] = mapped_column(String(32))
    # Имя атрибута не «metadata»: зарезервировано Declarative API (Table.metadata).
    node_meta: Mapped[dict | None] = mapped_column(JSONB, name="metadata")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class KnowledgeEdge(Base):
    __tablename__ = "knowledge_edges"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repo_id: Mapped[str] = mapped_column(String(36), ForeignKey("repos.id", ondelete="CASCADE"))
    source_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    edge_type: Mapped[str] = mapped_column(String(32), nullable=False)
    edge_meta: Mapped[dict | None] = mapped_column(JSONB, name="metadata")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ThreatModel(Base):
    __tablename__ = "threat_models"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repo_id: Mapped[str] = mapped_column(String(36), ForeignKey("repos.id", ondelete="CASCADE"))
    version: Mapped[str] = mapped_column(String(16), default="1.0", server_default="1.0")
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    model_json: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ===== Phase 2: Sandbox & Patches & Risk =====


class SandboxRun(Base):
    __tablename__ = "sandbox_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    scan_id: Mapped[str | None] = mapped_column(String(36))
    finding_id: Mapped[str | None] = mapped_column(String(36))
    profile: Mapped[str] = mapped_column(String(32), default="web_app", server_default="web_app")
    status: Mapped[str] = mapped_column(String(20), default="pending", server_default="pending")
    exploitable: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    confidence: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    exit_code: Mapped[int] = mapped_column(Integer, default=-1, server_default=text("-1"))
    stdout_preview: Mapped[str | None] = mapped_column(Text)
    stderr_preview: Mapped[str | None] = mapped_column(Text)
    results_json: Mapped[dict | None] = mapped_column(JSONB)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    error: Mapped[str | None] = mapped_column(Text)
    policy_breaches: Mapped[list | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class PatchProposal(Base):
    __tablename__ = "patch_proposals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    repo_id: Mapped[str | None] = mapped_column(String(36))
    finding_id: Mapped[str | None] = mapped_column(String(36))
    patch_type: Mapped[str] = mapped_column(String(16), default="minimal", server_default="minimal")
    file_path: Mapped[str | None] = mapped_column(String(1024))
    line_start: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    original_code: Mapped[str | None] = mapped_column(Text)
    patched_code: Mapped[str | None] = mapped_column(Text)
    diff: Mapped[str | None] = mapped_column(Text)
    rationale: Mapped[str | None] = mapped_column(Text)
    secure_alternative: Mapped[str | None] = mapped_column(Text)
    blast_radius: Mapped[str | None] = mapped_column(Text)
    backward_compat_risk: Mapped[str] = mapped_column(
        String(16), default="low", server_default="low"
    )
    regression_test: Mapped[str | None] = mapped_column(Text)
    validation_output: Mapped[str | None] = mapped_column(Text)
    lint_passed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    tests_passed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    status: Mapped[str] = mapped_column(String(20), default="pending", server_default="pending")
    pr_url: Mapped[str | None] = mapped_column(String(512))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class RiskScore(Base):
    __tablename__ = "risk_scores"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    finding_id: Mapped[str | None] = mapped_column(String(36))
    cvss_base: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    cvss_temporal: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    cvss_environmental: Mapped[float] = mapped_column(
        Float, default=0.0, server_default=text("0.0")
    )
    exploitability_score: Mapped[float] = mapped_column(
        Float, default=0.0, server_default=text("0.0")
    )
    impact_score: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    business_impact: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    overall_score: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    priority: Mapped[str] = mapped_column(String(20), default="p4_low", server_default="p4_low")
    vector_string: Mapped[str | None] = mapped_column(String(128))
    reasoning: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ===== Phase 3: Binary & Incidents & Safety =====


class BinaryAnalysis(Base):
    __tablename__ = "binary_analyses"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    sample_id: Mapped[str | None] = mapped_column(String(36))
    file_path: Mapped[str | None] = mapped_column(String(1024))
    file_size: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    sha256: Mapped[str | None] = mapped_column(String(64))
    format: Mapped[str | None] = mapped_column(String(16))
    architecture: Mapped[str | None] = mapped_column(String(32))
    verdict: Mapped[str | None] = mapped_column(String(32))
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    obfuscation_score: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    packer_hints: Mapped[list | None] = mapped_column(JSONB)
    capabilities: Mapped[list | None] = mapped_column(JSONB)
    mitre_attck: Mapped[list | None] = mapped_column(JSONB)
    wb_analysis: Mapped[dict | None] = mapped_column(JSONB)
    indicators: Mapped[list | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class IncidentEnrichment(Base):
    __tablename__ = "incident_enrichments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    incident_id: Mapped[str | None] = mapped_column(String(36))
    alert_id: Mapped[str | None] = mapped_column(String(36))
    code_root_cause: Mapped[str | None] = mapped_column(Text)
    file_path: Mapped[str | None] = mapped_column(String(1024))
    owner_team: Mapped[str | None] = mapped_column(String(128))
    repo: Mapped[str | None] = mapped_column(String(256))
    cloud_asset: Mapped[str | None] = mapped_column(String(256))
    mitre_enrichment: Mapped[list | None] = mapped_column(JSONB)
    cwe_mapping: Mapped[list | None] = mapped_column(JSONB)
    remediation_tasks: Mapped[list | None] = mapped_column(JSONB)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    enriched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SafetyAlert(Base):
    __tablename__ = "safety_alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str | None] = mapped_column(String(36))
    alert_type: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    description: Mapped[str | None] = mapped_column(Text)
    model: Mapped[str | None] = mapped_column(String(64))
    task: Mapped[str | None] = mapped_column(String(32))
    prompt_hash: Mapped[str | None] = mapped_column(String(64))
    evidence: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ===== Phase 4: Gateway & Governance =====


class GatewayProvider(Base):
    __tablename__ = "gateway_providers"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    alias: Mapped[str] = mapped_column(String(64), nullable=False)
    provider_key: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str | None] = mapped_column(String(128))
    base_url: Mapped[str | None] = mapped_column(String(512))
    role: Mapped[str | None] = mapped_column(String(32))
    cloud_allowed: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    config_json: Mapped[dict | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class GatewayInvocation(Base):
    __tablename__ = "gateway_invocations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    scan_id: Mapped[str | None] = mapped_column(String(36))
    phase: Mapped[str | None] = mapped_column(String(32))
    task: Mapped[str | None] = mapped_column(String(32))
    alias: Mapped[str | None] = mapped_column(String(64))
    provider: Mapped[str | None] = mapped_column(String(64))
    model: Mapped[str | None] = mapped_column(String(128))
    prompt_hash: Mapped[str | None] = mapped_column(String(64))
    response_hash: Mapped[str | None] = mapped_column(String(64))
    # Wave 5 (R-9.1/R-9.3) — object-storage keys for the REDACTED prompt/response
    # text (text itself never lives in a DB column); NULL when text capture is off.
    prompt_object_key: Mapped[str | None] = mapped_column(String(1024))
    response_object_key: Mapped[str | None] = mapped_column(String(1024))
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    estimated_cost_usd: Mapped[float] = mapped_column(
        Float, default=0.0, server_default=text("0.0")
    )
    latency_ms: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    status: Mapped[str] = mapped_column(String(20), default="completed", server_default="completed")
    error_code: Mapped[str | None] = mapped_column(String(32))
    policy_decision: Mapped[dict | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class LlmInvocationOutcome(Base):
    """Wave 5 (R-9.2) — objective label linking an LLM proposal to the arbiter verdict.

    One row per (finding produced by an LLM proposal) so the dataset can measure
    the rate at which model proposals were confirmed vs rejected by the wave-1
    evidence arbiter — the only objective "was the model right" signal. A single
    LLM call may produce several findings, hence a separate table rather than a
    denormalised column on gateway_invocations. ``finding_id`` / ``invocation_id``
    / ``scan_id`` are soft references (no FK) so this analytics write is fully
    decoupled from the findings-persistence transaction and can never break it.
    """

    __tablename__ = "llm_invocation_outcomes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str | None] = mapped_column(String(36))
    phase: Mapped[str | None] = mapped_column(String(32))
    task: Mapped[str | None] = mapped_column(String(32))
    invocation_id: Mapped[str | None] = mapped_column(String(36))
    finding_id: Mapped[str | None] = mapped_column(String(36))
    # Wave 5 (R-9.11) — producing model, for per-(task, model) quality metrics.
    model: Mapped[str | None] = mapped_column(String(128))
    vuln_class: Mapped[str | None] = mapped_column(String(64))
    model_tier: Mapped[int | None] = mapped_column(Integer)
    arbiter_tier: Mapped[int | None] = mapped_column(Integer)
    applicable: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false")
    )
    # confirmed | rejected | suspected | not_applicable | unknown
    # (whether the model over-claimed is computable as arbiter_tier < model_tier)
    outcome: Mapped[str | None] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    __table_args__ = (
        Index("ix_llm_invocation_outcomes_scan_id", "scan_id"),
        Index("ix_llm_invocation_outcomes_finding_id", "finding_id"),
        Index("ix_llm_invocation_outcomes_tenant_id", "tenant_id"),
    )


class ReactTrace(Base):
    """Wave 5 (R-9.4) — one persisted multi-step ReAct reasoning trace.

    Scalar metadata is kept inline; the full ordered steps (Thought/Action/
    Observation, including tool results) are redacted and written to object
    storage, referenced by ``steps_object_key`` — the intermediate steps are the
    most valuable part for analysis and training. Tenant-scoped with FORCE RLS.
    """

    __tablename__ = "react_traces"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str | None] = mapped_column(String(36))
    phase: Mapped[str | None] = mapped_column(String(32))
    task: Mapped[str | None] = mapped_column(String(32))
    answer_hash: Mapped[str | None] = mapped_column(String(64))
    iterations: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    steps_count: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    confidence: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    total_duration_seconds: Mapped[float] = mapped_column(
        Float, default=0.0, server_default=text("0.0")
    )
    stop_reason: Mapped[str | None] = mapped_column(String(32))
    evidence_backed: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false")
    )
    error: Mapped[str | None] = mapped_column(String(256))
    steps_object_key: Mapped[str | None] = mapped_column(String(1024))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    __table_args__ = (
        Index("ix_react_traces_scan_id", "scan_id"),
        Index("ix_react_traces_tenant_id", "tenant_id"),
    )


class BenchmarkRun(Base):
    __tablename__ = "benchmark_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    name: Mapped[str | None] = mapped_column(String(128))
    model: Mapped[str | None] = mapped_column(String(128))
    profile: Mapped[str | None] = mapped_column(String(32))
    datasets: Mapped[list | None] = mapped_column(JSONB)
    metrics_json: Mapped[dict | None] = mapped_column(JSONB)
    status: Mapped[str] = mapped_column(String(20), default="pending", server_default="pending")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_s: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class BountyProgram(Base):
    __tablename__ = "bounty_programs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    platform: Mapped[str] = mapped_column(String(32), nullable=False, default="private")
    scope_config: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    reward_range: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="draft", server_default="draft"
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (Index("ix_bounty_programs_tenant_id", "tenant_id"),)


class LlmModelAlias(Base):
    """Per-tenant LLM alias override — merged over env/config defaults at startup.

    One row per ``(tenant_id, alias)``. ``providers`` holds the list of provider
    configs in the same shape ``AliasRegistry.load_from_config`` consumes
    (``[{"key","base_url","model","cloud_allowed","price_input_per_million_usd",
    "price_output_per_million_usd"}, ...]``). DB rows override env/config defaults so
    an operator can remap any logical alias per tenant without a redeploy.
    """

    __tablename__ = "llm_model_aliases"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    alias: Mapped[str] = mapped_column(String(128), nullable=False)
    role: Mapped[str] = mapped_column(String(64), nullable=False, default="planner")
    providers: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        Index("ix_llm_model_aliases_tenant_alias", "tenant_id", "alias", unique=True),
    )


# --------------------------------------------------------------------------- #
# WP C/D governance + rotation persistence (cross-dialect JSON via variant).
# --------------------------------------------------------------------------- #

_JSON_VARIANT = JSON().with_variant(JSONB, "postgresql")


class LLMRotationState(Base):
    """Persisted multi-LLM rotation cursor (WP C).

    Stores the serialised :meth:`src.llm.rotation.LLMRotation.state` for a
    (tenant, scan, role) rotation chain so the A,B,A,B position survives restarts.
    """

    __tablename__ = "llm_rotation_states"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=True
    )
    role: Mapped[str] = mapped_column(String(64), nullable=False, default="report")
    profile_ids: Mapped[list[Any]] = mapped_column(_JSON_VARIANT, nullable=False, default=list)
    cursor: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    excluded: Mapped[list[Any]] = mapped_column(_JSON_VARIANT, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        Index("ix_llm_rotation_states_scope", "tenant_id", "scan_id", "role"),
    )


class EngagementRecord(Base):
    """Signed-engagement authorization envelope (WP A/D), append-only by convention.

    Mirrors :class:`src.governance.engagement.Engagement`. Rows are never edited in
    place — a revocation sets ``revoked=True`` rather than deleting, keeping the audit
    trail intact. ``signature`` holds an optional detached JWS/Ed25519 signature.

    Named ``governance_engagements`` to avoid colliding with the recon-campaign
    ``engagements`` table (:class:`src.db.models_recon.Engagement`), a different concept.
    """

    __tablename__ = "governance_engagements"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    allowed_targets: Mapped[list[Any]] = mapped_column(_JSON_VARIANT, nullable=False, default=list)
    allowed_tenants: Mapped[list[Any]] = mapped_column(_JSON_VARIANT, nullable=False, default=list)
    allowed_actions: Mapped[list[Any]] = mapped_column(_JSON_VARIANT, nullable=False, default=list)
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    max_rate_per_target: Mapped[int | None] = mapped_column(Integer, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (Index("ix_governance_engagements_tenant", "tenant_id"),)


class ApprovalRecord(Base):
    """Human-in-the-loop approval item (WP D), fail-closed.

    A destructive/sensitive action is enqueued here and is not executable until a human
    approves it (status ``approved``). Both approve and deny carry a decision reason.
    """

    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=gen_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default=text("'pending'"))
    decided_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (Index("ix_approvals_tenant_status", "tenant_id", "status"),)
