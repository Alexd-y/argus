"""DTOs for Finding / Evidence flowing between phases.

These are intentionally separate from the SQLAlchemy ORM models in
``src.db.models`` (which add storage concerns: id types, timestamps, RLS).
The DTOs mirror the domain model defined in Backlog/dev1_md §10 exactly,
and live in ``pipeline.contracts`` so the orchestrator and sandbox can
exchange findings without importing the persistence layer.
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime
from enum import IntEnum, StrEnum
from typing import Any, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    model_validator,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_S3_KEY_RE = re.compile(r"^[A-Za-z0-9!_.\-*'()/]{1,1024}$")
_CVSS_VECTOR_RE = re.compile(r"^CVSS:[34]\.[0-9]/[A-Z:/0-9]+$")


class FindingCategory(StrEnum):
    """Top-level vulnerability category (Backlog/dev1_md §10)."""

    SQLI = "sqli"
    XSS = "xss"
    RCE = "rce"
    LFI = "lfi"
    SSRF = "ssrf"
    SSTI = "ssti"
    XXE = "xxe"
    NOSQLI = "nosqli"
    LDAPI = "ldapi"
    CMDI = "cmdi"
    OPEN_REDIRECT = "open_redirect"
    CSRF = "csrf"
    CORS = "cors"
    AUTH = "auth"
    IDOR = "idor"
    JWT = "jwt"
    MISCONFIG = "misconfig"
    INFO = "info"
    SUPPLY_CHAIN = "supply_chain"
    CRYPTO = "crypto"
    SECRET_LEAK = "secret_leak"
    DOS = "dos"
    PROMPT_INJECTION = "prompt_injection"
    OTHER = "other"


class ConfidenceLevel(StrEnum):
    """Confidence in a finding (Backlog/dev1_md §10)."""

    SUSPECTED = "suspected"
    LIKELY = "likely"
    CONFIRMED = "confirmed"
    EXPLOITABLE = "exploitable"


class FindingStatus(StrEnum):
    """Lifecycle status of a finding (Backlog/dev1_md §10)."""

    NEW = "new"
    VALIDATED = "validated"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    FIXED = "fixed"


class EvidenceTier(IntEnum):
    """4-level evidence classification for pentest findings.

    Higher values mean stronger evidence of exploitability.
    Inspired by Shannon's ""No Exploit, No Report"" policy but
    more granular — findings are never silently discarded.
    """

    INFORMATIONAL = 1
    SUSPECTED = 2
    CONFIRMED = 3
    EXPLOITED = 4


#: Canonical home (R-5.1.1) of the human-readable tier label/description tables.
#: ``src.orchestration.evidence_tier`` re-exports these for legacy consumers.
EVIDENCE_TIER_LABELS: dict[EvidenceTier, str] = {
    EvidenceTier.EXPLOITED: "Exploited",
    EvidenceTier.CONFIRMED: "Confirmed",
    EvidenceTier.SUSPECTED: "Suspected",
    EvidenceTier.INFORMATIONAL: "Informational",
}

EVIDENCE_TIER_DESCRIPTIONS: dict[EvidenceTier, str] = {
    EvidenceTier.EXPLOITED: (
        "Working proof-of-concept exploit demonstrated. "
        "Impact is proven with screenshot, pcap, or shell access."
    ),
    EvidenceTier.CONFIRMED: (
        "Vulnerability is confirmed to exist (e.g., reflected input, "
        "error leak, timing delta) but a full exploit chain was not "
        "demonstrated."
    ),
    EvidenceTier.SUSPECTED: (
        "Source code or taint analysis identified a vulnerable path, "
        "but exploitation did not succeed (WAF, timeout, context limit, "
        "or other environmental constraint)."
    ),
    EvidenceTier.INFORMATIONAL: (
        "Recommendation or best-practice finding without direct "
        "exploitation evidence (e.g., missing security headers, "
        "verbose error messages, insecure configuration)."
    ),
}


class EvidenceKind(StrEnum):
    """Type of evidence attached to a finding (Backlog/dev1_md §10)."""

    RAW_OUTPUT = "raw_output"
    PARSED = "parsed"
    SCREENSHOT = "screenshot"
    PCAP = "pcap"
    OAST_CALLBACK = "oast_callback"
    VIDEO = "video"
    HAR = "har"
    DIFF = "diff"


class SSVCDecision(StrEnum):
    """CISA SSVC stakeholder-specific decision (Backlog/dev1_md §10)."""

    TRACK = "Track"
    TRACK_STAR = "Track*"
    ATTEND = "Attend"
    ACT = "Act"


class RecordKind(StrEnum):
    """What kind of record this is — orthogonal to severity (impact).

    See ``src/findings/taxonomy.py`` and ``docs/finding-severity-and-counting.md``.
    """

    VULNERABILITY = "vulnerability"
    HARDENING = "hardening"
    INFORMATIONAL = "informational"


class ValidationState(StrEnum):
    """Evidence strength — how strongly the finding is proven."""

    CONFIRMED = "confirmed"
    SUSPECTED = "suspected"
    INCONCLUSIVE = "inconclusive"
    REJECTED = "rejected"


class Lifecycle(StrEnum):
    """Operational state of the finding (distinct from validation)."""

    OPEN = "open"
    FIXED = "fixed"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class RemediationPriority(StrEnum):
    """Fix-queue ordering (distinct from severity). ``P0`` most urgent."""

    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class RemediationDTO(BaseModel):
    """Remediation hint attached to a finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    summary: StrictStr = Field(min_length=1, max_length=2000)
    references: list[StrictStr] = Field(default_factory=list, max_length=32)


class ReproducerSpecDTO(BaseModel):
    """Reproducer recipe for a finding (safe, non-destructive)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    method: StrictStr = Field(min_length=1, max_length=16)
    target: StrictStr = Field(min_length=1, max_length=2048)
    request_template: StrictStr = Field(min_length=1, max_length=8000)
    expected_signal: StrictStr = Field(min_length=1, max_length=2000)
    canary_token: StrictStr | None = Field(default=None, min_length=8, max_length=128)


class ScenarioContextDTO(BaseModel):
    """Executable-playbook / scenario context attached to a finding (P7-WSTG-007).

    Bridges a confirmed VA scenario (``src.playbooks`` executor + oracle result)
    to the :class:`FindingDTO`. Every field is Optional so existing producers
    that never ran a scenario stay valid (SI-7, back-compat).

    SECURITY (SI-3): ``baseline_*`` / ``mutated_*`` request/response payloads are
    already-redacted representations. The confirmation→finding bridge redacts
    them (cookies / Authorization / token / password / otp) via the single
    redaction implementation in :mod:`src.playbooks.evidence` *before* building
    this DTO — there is no unredacted persistence path. ``redactions_applied``
    records how many secret values were masked for auditability.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: StrictStr | None = Field(default=None, max_length=128)
    scenario_version: StrictStr | None = Field(default=None, max_length=32)
    playbook_run_id: StrictStr | None = Field(default=None, max_length=64)
    source_principal: StrictStr | None = Field(default=None, max_length=64)
    target_principal: StrictStr | None = Field(default=None, max_length=64)
    role: StrictStr | None = Field(default=None, max_length=64)
    baseline_request: StrictStr | None = Field(default=None, max_length=131_072)
    baseline_response: StrictStr | None = Field(default=None, max_length=1_048_576)
    mutated_request: StrictStr | None = Field(default=None, max_length=131_072)
    mutated_response: StrictStr | None = Field(default=None, max_length=1_048_576)
    response_diff: dict[str, Any] | None = Field(default=None)
    state_check: StrictStr | None = Field(default=None, max_length=4000)
    oracle_result: StrictStr | None = Field(default=None, max_length=4000)
    cleanup_status: StrictStr | None = Field(default=None, max_length=64)
    provenance: StrictStr | None = Field(default=None, max_length=1024)
    approval_id: StrictStr | None = Field(default=None, max_length=64)
    redactions_applied: StrictInt = Field(default=0, ge=0, le=100_000)


def _utcnow() -> datetime:
    return datetime.now(tz=UTC)


class EvidenceDTO(BaseModel):
    """Evidence record (Backlog/dev1_md §10)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    # Wave 2 (R-5.3.x): evidence is produced by a tool run *before* any finding
    # is parsed — and some outputs never become a finding. The natural owner is
    # ``tool_run_id`` (always known); ``finding_id`` is linked later, so it is
    # optional here (NULL = raw tool-run evidence not yet tied to a finding).
    finding_id: UUID | None = None
    # Optional too: browser/HTTP evidence (HAR, screenshot, video) is not a
    # sandbox tool run. NULL = evidence not sourced from a tool run.
    tool_run_id: UUID | None = None
    kind: EvidenceKind
    s3_key: StrictStr = Field(min_length=1, max_length=1024)
    sha256: StrictStr = Field(min_length=64, max_length=64)
    # R-16 content type is part of the persisted evidence row; carry it on the
    # DTO so the rowdata round-trip is lossless (wave 2 — evidence_dto_links).
    content_type: StrictStr | None = None
    redactions_applied: StrictInt = Field(ge=0, le=10_000, default=0)
    created_at: datetime = Field(default_factory=_utcnow)

    @model_validator(mode="after")
    def _validate(self) -> Self:
        if not _SHA256_RE.fullmatch(self.sha256):
            raise ValueError("sha256 must be lowercase 64-char hex")
        if not _S3_KEY_RE.fullmatch(self.s3_key):
            raise ValueError("s3_key contains illegal characters")
        return self


class FindingDTO(BaseModel):
    """Finding record (Backlog/dev1_md §10)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    tenant_id: UUID
    scan_id: UUID
    asset_id: UUID
    tool_run_id: UUID
    category: FindingCategory
    cwe: list[StrictInt] = Field(min_length=1, max_length=16)
    # CVSS is genuinely optional: a finding may carry only a severity band, or
    # no numeric score at all. ``None`` means "no CVSS" — NOT a fabricated 0.0
    # or a sentinel vector. When a vector IS present it must be well-formed
    # (validated below); a score without a vector, or vice-versa, is allowed.
    cvss_v3_vector: StrictStr | None = Field(default=None, max_length=128)
    cvss_v3_score: StrictFloat | None = Field(default=None, ge=0.0, le=10.0)
    # ARG-044 — intel-tier enrichment. All five fields are optional /
    # default to a "no signal" value so the DTO stays backward-compatible
    # with Cycle 1-3 producers that only populate the CVSS axis.
    epss_score: StrictFloat | None = Field(default=None, ge=0.0, le=1.0)
    epss_percentile: StrictFloat | None = Field(default=None, ge=0.0, le=1.0)
    kev_listed: StrictBool = False
    kev_added_date: date | None = None
    ssvc_decision: SSVCDecision = SSVCDecision.TRACK
    owasp_wstg: list[StrictStr] = Field(default_factory=list, max_length=32)
    mitre_attack: list[StrictStr] = Field(default_factory=list, max_length=32)
    confidence: ConfidenceLevel
    status: FindingStatus
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=64)
    reproducer: ReproducerSpecDTO | None = None
    remediation: RemediationDTO | None = None
    first_seen: datetime = Field(default_factory=_utcnow)
    last_seen: datetime = Field(default_factory=_utcnow)
    evidence_tier: EvidenceTier | None = Field(
        default=None,
        description=(
            "4-level evidence classification. "
            "EXPLOITED=4 (working payload), CONFIRMED=3 (reproduced), "
            "SUSPECTED=2 (code analysis only), INFORMATIONAL=1 (no direct exploitation)."
        ),
    )
    payload_attempted: list[StrictStr] = Field(
        default_factory=list,
        max_length=32,
        description="All exploit payloads attempted (successful and failed).",
    )
    payload_successful: list[StrictStr] = Field(
        default_factory=list,
        max_length=32,
        description="Only confirmed working exploit payloads.",
    )
    taint_path: list[StrictStr] | None = Field(
        default=None,
        max_length=64,
        description="Source-to-sink taint path from code analysis (None = no code analysis done).",
    )
    code_location: StrictStr | None = Field(
        default=None,
        max_length=512,
        description="File:line location from white-box source analysis.",
    )
    # P7-WSTG-007 (G-3) — optional executable-scenario provenance. Populated by
    # the confirmation→finding bridge (:mod:`src.reports.finding_bridge`) when a
    # finding is backed by a confirmed playbook scenario. Optional/default None
    # so all Cycle 1-3 producers stay valid (SI-7, back-compat).
    scenario_context: ScenarioContextDTO | None = Field(default=None)
    # Canonical taxonomy axes (see src/findings/taxonomy.py). All optional so
    # existing producers stay valid; when absent, consumers derive them from
    # the legacy ``confidence`` / ``status`` fields via the taxonomy helpers.
    # These are STRICTLY separate axes — impact (severity) is elsewhere.
    record_kind: RecordKind | None = Field(
        default=None,
        description="vulnerability | hardening | informational (orthogonal to severity).",
    )
    validation: ValidationState | None = Field(
        default=None,
        description="Evidence strength: confirmed | suspected | inconclusive | rejected.",
    )
    lifecycle: Lifecycle | None = Field(
        default=None,
        description="Operational state: open | fixed | accepted_risk | false_positive.",
    )
    remediation_priority: RemediationPriority | None = Field(
        default=None,
        description="Fix-queue ordering P0–P4 (distinct from severity).",
    )

    @model_validator(mode="after")
    def _validate(self) -> Self:
        for cwe_id in self.cwe:
            if cwe_id <= 0:
                raise ValueError(f"CWE id must be positive, got {cwe_id}")
        if self.cvss_v3_vector is not None and not _CVSS_VECTOR_RE.fullmatch(self.cvss_v3_vector):
            raise ValueError(
                "cvss_v3_vector must look like 'CVSS:3.x/AV:.../...' or 'CVSS:4.0/...'"
            )
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must not precede first_seen")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("evidence_ids must not contain duplicates")
        return self
