"""ARGUS Backend — configuration from environment."""

import logging
import os
import re
from typing import Literal, Self

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings from env vars."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = "postgresql+asyncpg://argus:argus@localhost:5432/argus"

    @field_validator("database_url", mode="after")
    @classmethod
    def ensure_asyncpg(cls, v: str) -> str:
        if v.startswith("postgresql://") and "+asyncpg" not in v:
            return v.replace("postgresql://", "postgresql+asyncpg://", 1)
        return v

    jwt_secret: str = ""
    # Integration-credential at-rest encryption key (admin /admin/system secret store).
    # CSV of url-safe base64 Fernet keys, NEWEST FIRST (MultiFernet, rotation-safe).
    # Empty → the key is DERIVED from JWT_SECRET via HKDF-SHA256 (no new required
    # secret; stored credentials survive restart because JWT_SECRET is stable).
    # Env: ARGUS_SECRETS_KEK.
    argus_secrets_kek: str = ""
    jwt_expiry: str = "15m"
    jwt_algorithm: str = "HS256"
    cors_origins: str = "*"
    vercel_frontend_url: str = ""
    debug: bool = False
    dev_login_bypass_enabled: bool = False
    api_keys: list[str] = Field(default_factory=list)
    log_level: str = "INFO"
    # Log rendering: "json" = one NDJSON object per record (includes every
    # structured ``extra={...}`` field — the operator stream for Loki/CloudWatch
    # and the machine-parseable sink for e.g. evidence_arbiter_verdict). "console"
    # = human-readable lines that still APPEND the extra fields (key=value) so the
    # numbers are visible in a plain ``podman logs``. Env: ARGUS_LOG_FORMAT.
    log_format: Literal["json", "console"] = Field(
        default="json",
        validation_alias=AliasChoices("ARGUS_LOG_FORMAT", "log_format"),
    )
    version: str = "0.1.0"
    environment: str = Field(
        default="development",
        validation_alias=AliasChoices("ENVIRONMENT", "environment"),
    )
    # Fallback tenant for background/system work that has no request principal.
    # It is NOT a fallback for unauthenticated requests: tenant resolution
    # always demands an authenticated principal (SEC-001, src/core/tenant.py).
    default_tenant_id: str = "00000000-0000-0000-0000-000000000001"

    # LLM Providers (Phase 6) — at least one required for AI orchestration
    openai_api_key: str | None = None
    deepseek_api_key: str | None = None
    openrouter_api_key: str | None = None
    google_api_key: str | None = None
    kimi_api_key: str | None = None
    perplexity_api_key: str | None = None
    # NVIDIA NIM (WP C). ``nvidia_api_key`` is the hosted build.nvidia.com key
    # (``nvapi-…``) used only for NON-sensitive cloud tasks (reports / OSINT triage /
    # rotation) behind the redaction gate — never pentest analysis (WRB-001).
    # ``nvidia_nim_base_url`` points at a self-hosted NIM container; when set, that
    # provider is LOCAL and may sit beside WRB in analysis chains.
    nvidia_api_key: str | None = None
    nvidia_nim_base_url: str | None = None
    llm_primary_provider: str = Field(
        default="",
        validation_alias=AliasChoices("LLM_PRIMARY_PROVIDER", "llm_primary_provider"),
    )
    max_cost_per_scan_usd: float = Field(
        default=10.0,
        validation_alias=AliasChoices("MAX_COST_PER_SCAN_USD", "max_cost_per_scan_usd"),
    )

    # --- Platform-hardening A (§7 budget ledger / §8 leases) ------------------
    # Staged rollout: when enabled the per-scan cost tracker also books usage
    # into the authoritative durable budget ledger. Default OFF keeps existing
    # behaviour byte-identical until the ledger is validated in the target env.
    budget_ledger_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("BUDGET_LEDGER_ENABLED", "budget_ledger_enabled"),
    )
    # When a scan declares an engagement scope (lab_allowed_targets /
    # argus_lab_allowed_targets), confine active sandbox tools to it in EVERY mode:
    # an out-of-scope target is denied at the tool choke point. Scope-less scans are
    # unaffected. Operators can disable the confine here if it misfires.
    scan_scope_enforcement: bool = Field(
        default=True,
        validation_alias=AliasChoices("SCAN_SCOPE_ENFORCEMENT", "scan_scope_enforcement"),
    )
    # GC prior report rows + MinIO objects when a new generate-all bundle is enqueued,
    # so a scan keeps only its latest bundle (no N× report_id/object accumulation).
    report_gc_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("REPORT_GC_ENABLED", "report_gc_enabled"),
    )
    # Hard cap for the report-generation LLM path (cloud reasoner). Report workers
    # have no scan ledger (the registry is process-local to the scan worker), so a
    # bounded, isolated in-memory ledger is registered per report run under these
    # caps. 0 = deny the paid cloud report call (falls back to the local model).
    report_ledger_max_cost_usd: float = Field(
        default=0.5,
        validation_alias=AliasChoices("REPORT_LEDGER_MAX_COST_USD", "report_ledger_max_cost_usd"),
    )
    report_ledger_max_tokens: int = Field(
        default=200000,
        validation_alias=AliasChoices("REPORT_LEDGER_MAX_TOKENS", "report_ledger_max_tokens"),
    )
    # Distributed concurrency leases (§8). Conservative defaults — do NOT raise
    # target load automatically. 0 = unbounded (lease not enforced for that pool).
    lease_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("LEASE_ENABLED", "lease_enabled"),
    )
    lease_ttl_seconds: int = Field(
        default=120,
        validation_alias=AliasChoices("LEASE_TTL_SECONDS", "lease_ttl_seconds"),
    )
    lease_provider_capacity: int = Field(
        default=4,
        validation_alias=AliasChoices("LEASE_PROVIDER_CAPACITY", "lease_provider_capacity"),
    )
    lease_tenant_capacity: int = Field(
        default=6,
        validation_alias=AliasChoices("LEASE_TENANT_CAPACITY", "lease_tenant_capacity"),
    )
    lease_scan_capacity: int = Field(
        default=4,
        validation_alias=AliasChoices("LEASE_SCAN_CAPACITY", "lease_scan_capacity"),
    )
    lease_browser_capacity: int = Field(
        default=2,
        validation_alias=AliasChoices("LEASE_BROWSER_CAPACITY", "lease_browser_capacity"),
    )
    lease_tool_capacity: int = Field(
        default=3,
        validation_alias=AliasChoices("LEASE_TOOL_CAPACITY", "lease_tool_capacity"),
    )
    lease_host_capacity: int = Field(
        default=1,
        validation_alias=AliasChoices("LEASE_HOST_CAPACITY", "lease_host_capacity"),
    )
    # §8.2/§10: route exploitation tool runs through the verifiable ephemeral
    # sandbox lifecycle (create → exec → collect → destroy, create-fails-closed)
    # backed by the hardened Docker adapter. Default OFF keeps the existing
    # shared-container ``docker exec`` path byte-identical until validated.
    sandbox_lifecycle_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("SANDBOX_LIFECYCLE_ENABLED", "sandbox_lifecycle_enabled"),
    )
    # Which hardened lifecycle backend runs the ephemeral sandbox: ``docker``
    # (default; local daemon / ECS-on-EC2) or ``k8s`` (short-lived hardened Pod).
    sandbox_lifecycle_backend: str = Field(
        default="docker",
        validation_alias=AliasChoices("SANDBOX_LIFECYCLE_BACKEND", "sandbox_lifecycle_backend"),
    )

    # WhiteRabbitNeo — primary pentest AI (локально, $0)
    whiterabbitneo_url: str = Field(
        default="",
        validation_alias=AliasChoices("WHITERABBITNEO_URL", "whiterabbitneo_url"),
    )
    whiterabbitneo_api_key: str = Field(
        default="",
        validation_alias=AliasChoices("WHITERABBITNEO_API_KEY", "whiterabbitneo_api_key"),
    )
    whiterabbitneo_timeout_seconds: float = Field(
        default=600.0,
        ge=10.0,
        le=7200.0,
        validation_alias=AliasChoices(
            "WHITERABBITNEO_TIMEOUT_SEC",
            "whiterabbitneo_timeout_seconds",
        ),
    )
    # Sampling temperature for WRB pentest analysis. Default 0.0 (greedy decoding)
    # makes threat-modeling / vuln-analysis / tool-planning / dedup reproducible
    # run-to-run for the same input, eliminating the primary source of
    # "same target → different findings" variance. Raise (e.g. 0.3) to trade
    # reproducibility for answer diversity.
    whiterabbitneo_temperature: float = Field(
        default=0.0,
        ge=0.0,
        le=2.0,
        validation_alias=AliasChoices(
            "WHITERABBITNEO_TEMPERATURE",
            "whiterabbitneo_temperature",
        ),
    )
    # Deterministic sampling seed forwarded to the vLLM server. Negative value
    # disables the seed (server picks its own). Only affects output when
    # temperature > 0; harmless at temperature 0.
    whiterabbitneo_seed: int = Field(
        default=42,
        validation_alias=AliasChoices(
            "WHITERABBITNEO_SEED",
            "whiterabbitneo_seed",
        ),
    )
    # Real context window (tokens) of the served WhiteRabbitNeo model. Set this
    # to the backing server's actual n_ctx (e.g. a Q4_K_M gguf served with
    # n_ctx=8192) so the adapter trims prompts to fit and large pentest prompts
    # do not overflow the window and get rejected with HTTP 400. 0 → fall back to
    # the model registry value. Env: WHITERABBITNEO_MAX_CONTEXT_TOKENS.
    whiterabbitneo_max_context_tokens: int = Field(
        default=0,
        validation_alias=AliasChoices(
            "WHITERABBITNEO_MAX_CONTEXT_TOKENS",
            "whiterabbitneo_max_context_tokens",
        ),
    )
    # Completion-token budget for WRB phase calls. The local 7B truncates its
    # JSON (finish_reason=="length") when this is too small for a rich
    # vuln_analysis, impoverishing the findings. Raised from the old hardcoded
    # 4096 so the analysis is not cut off; the adapter still clamps it to fit the
    # real context window (needs a matching WHITERABBITNEO_MAX_CONTEXT_TOKENS and
    # the backing server's --ctx-size). Env: WHITERABBITNEO_MAX_TOKENS.
    whiterabbitneo_max_tokens: int = Field(
        default=8192,
        ge=512,
        le=32768,
        validation_alias=AliasChoices("WHITERABBITNEO_MAX_TOKENS", "whiterabbitneo_max_tokens"),
    )
    # External LLM Gateway URL (optional — uses in-process routing when unset)
    llm_gateway_url: str = Field(
        default="",
        validation_alias=AliasChoices("LLM_GATEWAY_URL", "llm_gateway_url"),
    )
    # Unified in-process LLM gateway (Stage B). When true, call_llm_unified() delegates
    # typed tasks to UnifiedLlmGateway.generate() with alias failover.
    # Env: ARGUS_UNIFIED_LLM_GATEWAY (default true — set false for legacy rollback).
    argus_unified_llm_gateway: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_UNIFIED_LLM_GATEWAY",
            "argus_unified_llm_gateway",
        ),
    )
    # Single control plane for exploitation tools. When true, the exploitation
    # executor routes tools through the signed ToolRegistry + DockerSandboxAdapter
    # (argv compiled from the signed descriptor in an ephemeral hardened
    # container) by default, instead of the legacy hardcoded ``docker exec``
    # branches. The per-scan ``use_docker_sandbox_runner`` option still forces it
    # on for a single scan. Legacy remains the automatic fallback for
    # uncatalogued / approval-gated / unmappable tools, so enabling this is a
    # strict superset. Default false for a conservative rollout.
    # Env: ARGUS_EXPLOITATION_SIGNED_RUNNER.
    argus_exploitation_signed_runner: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_EXPLOITATION_SIGNED_RUNNER",
            "argus_exploitation_signed_runner",
        ),
    )
    # Single control plane for the VA active-scan runner. When true, VA active
    # scans route through the signed ToolRegistry + DockerSandboxAdapter (argv
    # compiled from the signed descriptor) instead of the caller-built argv +
    # ``docker exec`` path. Because the signed descriptor's command_template
    # becomes authoritative (the caller's custom argv is not used), this changes
    # WHICH command runs — hence a conservative default-off, opt-in rollout with
    # automatic legacy fallback for uncatalogued / unmappable tools.
    # Env: ARGUS_RECON_SIGNED_RUNNER.
    argus_recon_signed_runner: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_RECON_SIGNED_RUNNER",
            "argus_recon_signed_runner",
        ),
    )
    # Structured-output enforcement for the 8-phase scan pipeline. When true, an
    # LLM phase response that parses as JSON but does NOT match the phase schema
    # (:func:`src.orchestration.prompt_registry.get_schema`) is rejected and the
    # existing JSON fixer-retry loop is triggered (instead of accepting loose,
    # schema-invalid JSON). On final failure the phase still degrades to ``None``
    # exactly as today, so this is a strict superset. Default false — enabling it
    # tightens contract adherence but should be validated against a live model.
    # Env: ARGUS_SCAN_SCHEMA_ENFORCEMENT.
    argus_scan_schema_enforcement: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_SCAN_SCHEMA_ENFORCEMENT",
            "argus_scan_schema_enforcement",
        ),
    )
    # Number of JSON-fixer re-prompts when a phase LLM returns unparseable JSON
    # (a small local GGUF model intermittently emits malformed/truncated output).
    # Each retry re-asks the model to repair its own output; the final attempt
    # uses a stricter JSON-only re-prompt. 0 disables retries. Env:
    # ARGUS_JSON_FIXER_RETRIES. Kept on WRB only (WRB-001 — no cloud fallback for
    # pentest analysis).
    argus_json_fixer_retries: int = Field(
        default=2,
        ge=0,
        le=5,
        validation_alias=AliasChoices("ARGUS_JSON_FIXER_RETRIES", "argus_json_fixer_retries"),
    )
    # Adaptive planner→critic→executor→verifier loop (overhaul §6). When true,
    # eligible scan work is driven by the runtime AssetGraph feedback loop
    # (src/orchestration/adaptive_loop.py) instead of a fixed linear phase pass —
    # actions are proposed from untested surfaces, executed via the signed single
    # control plane, verified, and the graph is updated until a coverage/budget
    # stop condition. Default false: the linear 8-phase FSM is unchanged. Full
    # state-machine adoption is staged; the engine + production adapters ship
    # first. Env: ARGUS_ADAPTIVE_LOOP.
    argus_adaptive_loop: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_ADAPTIVE_LOOP",
            "argus_adaptive_loop",
        ),
    )
    # Quick execution mode (execution_mode=quick). Fail-closed default.
    # Distinct from SCAN_MODE=quick (scan depth) and ARGUS_ACTIVE_INJECTION_MODE=quick.
    # Env: ARGUS_QUICK_MODE_ENABLED (true/1).
    quick_mode_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_QUICK_MODE_ENABLED",
            "quick_mode_enabled",
        ),
    )
    # Profile & orchestration rework (staged rollout — opt-in, additive):
    #   * canonical_report_snapshot_enabled — emit ReportDocumentV1 + JSON/MD/XML/PDF
    #     companion artifacts from one immutable snapshot (R7).
    #   * mcp_registrability_gate_enabled — filter MCP tool catalog through the
    #     signed-descriptor registrability gate (R9).
    #   * typed_intent_compiler_enabled — route VA/exploitation LLM output through
    #     the deterministic typed-intent compiler (R8).
    #   * profile_checkpoint_enabled — persist a durable ScanCheckpointV1 into
    #     scan.options and drive phase selection from the frozen profile (R11).
    canonical_report_snapshot_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_CANONICAL_REPORT_SNAPSHOT",
            "canonical_report_snapshot_enabled",
        ),
    )
    # Emit the mandatory per-finding Valhalla LLM remediation/closure deliverable
    # (MD/XML/HTML/JSON + manifest) alongside the standard Valhalla artifacts.
    # Opt-in + fail-soft: never breaks standard tier outputs. Requires a
    # configured report LLM provider; without one the release is an honest
    # incomplete draft, not a false final.
    # Default ON (Phase 16 / operator requirement): every finding gets an LLM
    # remediation plan + closure conclusion via the cloud report LLM. Set to false
    # only for offline/air-gapped runs with no report LLM provider.
    valhalla_llm_remediation_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_VALHALLA_LLM_REMEDIATION",
            "valhalla_llm_remediation_enabled",
        ),
    )
    # valhalla_release_blockers_enabled — fail-closed release gate (Phase G/§33). When
    # enabled, ``valhalla_release_blockers`` (+ Phase O/T/U/Q rules) is evaluated before
    # a Valhalla release is marked ``ready``. On any blocker the release is published as
    # an **honest draft** (``generation_status='draft'``, artifacts still emitted, reasons
    # recorded) — never ``ready`` and never a silent pass. Default True: a report that
    # does not satisfy the completeness/evidence/LLM/review contract must not claim to be
    # a finished assessment. Set False only for legacy/offline environments.
    valhalla_release_blockers_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_VALHALLA_RELEASE_BLOCKERS",
            "valhalla_release_blockers_enabled",
        ),
    )
    # artifact_ledger_enforced — Wave 4 / R-6.1.2 per-artifact accounting ledger. When
    # on, the report pipeline reconciles every stored artifact (Evidence rows, tool-run
    # outputs) against what the report references and records a ledger row per artifact
    # (presented | excluded | unprocessed). Any ``unprocessed`` artifact — one the scan
    # collected but the report silently dropped — becomes a release blocker folded into
    # the Valhalla honest-draft gate. The ledger is always built + persisted + logged;
    # this flag only controls whether ``unprocessed`` blocks the release. Staged like the
    # other completeness gates; default True (fail-closed on silent artifact loss).
    artifact_ledger_enforced: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_ARTIFACT_LEDGER_ENFORCED",
            "artifact_ledger_enforced",
        ),
    )
    # artifact_ledger_size_limit_bytes — artifacts larger than this are accounted as an
    # explicit ``size_limit`` exclusion rather than silently dropped (R-6.1.1). 0 disables
    # the size rule. Default 0 (off) — size capping is a tenant/profile decision.
    artifact_ledger_size_limit_bytes: int = Field(
        default=0,
        ge=0,
        validation_alias=AliasChoices(
            "ARGUS_ARTIFACT_LEDGER_SIZE_LIMIT",
            "artifact_ledger_size_limit_bytes",
        ),
    )
    # valhalla_legacy_pdf — Phase 1 (formats prompt). The canonical snapshot bundle
    # (ReportDocumentV1 → renderers → ``canonical_pdf``) is the single source of truth
    # for every Valhalla format including PDF. The legacy ``generators.generate_pdf`` /
    # ``valhalla.html.j2`` path produced a *second*, divergent PDF (different brand,
    # counts, WSTG %) shipped in the same bundle (C-01…C-09). Default False: for
    # tier=valhalla the legacy ``pdf`` artifact is not generated, leaving exactly one
    # PDF. Set True only to temporarily resurrect the legacy layout for comparison.
    valhalla_legacy_pdf: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_VALHALLA_LEGACY_PDF",
            "valhalla_legacy_pdf",
        ),
    )
    # valhalla_single_artifact_per_format — ship EXACTLY ONE file per format for the
    # Valhalla tier (json/xml/html/pdf), rendered with the user-facing "secreport"
    # Jinja design (valhalla_secreport_base.html.j2). The canonical ReportDocumentV1
    # snapshot stays the provability record but is kept IN-MEMORY only: the release
    # gate, content parity and the verification kit are all computed in-memory, so
    # provability is unaffected while the duplicate ``canonical_<fmt>`` and
    # ``valhalla_llm_<fmt>`` objects are no longer persisted (the verification kit +
    # llm manifest are still stored). The Jinja PDF becomes the single Valhalla PDF.
    # Default True — a scan then yields one json/xml/html/pdf each, not three
    # divergent variants. Set False to restore the canonical_* / valhalla_llm_* set.
    valhalla_single_artifact_per_format: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_VALHALLA_SINGLE_ARTIFACT_PER_FORMAT",
            "valhalla_single_artifact_per_format",
        ),
    )
    # valhalla_senior_poc_gate_enabled — §15.2 per-class confirmation bar. When on, a
    # provable finding whose PoC does not meet its class rule (e.g. XSS reflection
    # without browser execution, SQLi timing without a boolean/error control) is
    # downgraded from confirmed/exploitable to ``suspected`` with a printed reason.
    # Staged rollout: default False so the base snapshot keeps the existing evidence-
    # gate semantics until PoC payloads reliably carry discriminator/negative-control.
    # ``confirmation_class`` is always recorded regardless of this flag.
    valhalla_senior_poc_gate_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_VALHALLA_SENIOR_POC_GATE",
            "valhalla_senior_poc_gate_enabled",
        ),
    )
    # report_senior_prompts_v2_enabled — Phase P senior report prompts (§21). Staged:
    # default False keeps the validated legacy prompt until v2 is proven end-to-end.
    report_senior_prompts_v2_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_REPORT_SENIOR_PROMPTS_V2",
            "report_senior_prompts_v2_enabled",
        ),
    )
    mcp_registrability_gate_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_MCP_REGISTRABILITY_GATE",
            "mcp_registrability_gate_enabled",
        ),
    )
    typed_intent_compiler_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_TYPED_INTENT_COMPILER",
            "typed_intent_compiler_enabled",
        ),
    )
    profile_checkpoint_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_PROFILE_CHECKPOINT",
            "profile_checkpoint_enabled",
        ),
    )
    # Quick profile UPPER CLAMPS (not business defaults — those live in
    # backend/config/quick/profiles.yaml). Unset = YAML default is the cap.
    quick_compact_wall_clock_seconds: int | None = Field(
        default=None,
        ge=1,
        le=86_400,
        validation_alias=AliasChoices(
            "QUICK_COMPACT_WALL_CLOCK_SECONDS",
            "quick_compact_wall_clock_seconds",
        ),
    )
    quick_balanced_wall_clock_seconds: int | None = Field(
        default=None,
        ge=1,
        le=86_400,
        validation_alias=AliasChoices(
            "QUICK_BALANCED_WALL_CLOCK_SECONDS",
            "quick_balanced_wall_clock_seconds",
        ),
    )
    quick_extended_wall_clock_seconds: int | None = Field(
        default=None,
        ge=1,
        le=86_400,
        validation_alias=AliasChoices(
            "QUICK_EXTENDED_WALL_CLOCK_SECONDS",
            "quick_extended_wall_clock_seconds",
        ),
    )
    quick_max_wall_clock_seconds: int | None = Field(
        default=None,
        ge=1,
        le=86_400,
        validation_alias=AliasChoices(
            "QUICK_MAX_WALL_CLOCK_SECONDS",
            "quick_max_wall_clock_seconds",
        ),
    )
    # Deployment gate for Quick cloud LLM. Default false; tenant cannot enable alone.
    quick_cloud_llm_allowed: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "QUICK_CLOUD_LLM_ALLOWED",
            "quick_cloud_llm_allowed",
        ),
    )

    # Data Sources (Phase 6) — optional
    censys_api_key: str | None = None
    securitytrails_api_key: str | None = None
    virustotal_api_key: str | None = None
    hibp_api_key: str | None = None
    # REM-005: recon/intel provider keys documented in infra/.env.example
    # (NVD_API_KEY, EXPLOITDB_API_KEY, URLSCAN_API_KEY, ABUSEIPDB_API_KEY,
    # GREYNOISE_API_KEY, OTX_API_KEY). Reconciled into Settings so the declared
    # env is actually loaded (pydantic-settings maps field -> UPPERCASE env).
    nvd_api_key: str | None = None
    exploitdb_api_key: str | None = None
    urlscan_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    greynoise_api_key: str | None = None
    otx_api_key: str | None = None

    # Dark Web Monitoring (DWM) provider keys — all optional, off-by-default.
    # A source whose key is unset is skipped (gated via DataSourceClient.is_available).
    ahmia_base_url: str | None = None
    dehashed_username: str | None = None
    dehashed_api_key: str | None = None
    leakcheck_api_key: str | None = None
    psbdmp_api_key: str | None = None
    telegram_api_id: str | None = None
    telegram_api_hash: str | None = None
    # Hidden-network crawling (W-8) runs ONLY in the isolated argus-darkweb-collector
    # sandbox (egress via Tor SOCKS / I2P SAM). Off unless the proxies are configured.
    darkweb_tor_socks: str | None = None
    darkweb_i2p_sam: str | None = None
    # Entitlement allowlist (comma-separated tenant ids, or "*" for all). Operators use
    # this to grant DWM in dev / to tenants without a paid-plan Subscription row. The
    # entitlement gate is otherwise resolved server-side from the paid Subscription /
    # ScanQuota tier and FAILS CLOSED (deny) when a tenant's entitlement is unknown.
    dark_web_entitled_tenants: str | None = None

    # MinIO/S3 (Phase 7 — reports, screenshots). Env: MINIO_ENDPOINT, MINIO_ACCESS_KEY, etc.
    minio_endpoint: str = "localhost:9000"
    minio_access_key: str = "argus"
    minio_secret_key: str = "argussecret"
    minio_bucket: str = "argus"
    # Dedicated bucket for generated report files (presigned/download); stage artifacts stay in minio_bucket / stage buckets.
    minio_reports_bucket: str = "argus-reports"
    # Dedicated bucket for Dark Web Monitoring raw records (encrypted; PII-minimised, pre-signed TTL access).
    minio_darkweb_bucket: str = "argus-darkweb"
    minio_secure: bool = False
    # External URL for presigned links in reports (replaces internal Docker hostname).
    # When unset, presigned URLs are returned as-is (dev mode).
    minio_public_url: str | None = None

    # P2 — Optional message queue (NATS / RabbitMQ)
    message_queue_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("MESSAGE_QUEUE_ENABLED", "message_queue_enabled"),
    )
    message_queue_backend: Literal["nats", "rabbitmq", "none"] = Field(
        default="none",
        validation_alias=AliasChoices("MESSAGE_QUEUE_BACKEND", "message_queue_backend"),
    )
    nats_url: str = Field(
        default="nats://localhost:4222",
        validation_alias=AliasChoices("NATS_URL", "nats_url"),
    )
    rabbitmq_url: str = Field(
        default="amqp://guest:guest@localhost:5672/",
        validation_alias=AliasChoices("RABBITMQ_URL", "rabbitmq_url"),
    )

    # ARG-041 — Observability (OpenTelemetry + Prometheus + cardinality discipline)
    # Tenant hash salt MUST be set in production; default empty triggers warning.
    # Used to compute tenant_hash = sha256(tenant_id + salt)[:16] for metric/span labels.
    tenant_hash_salt: str = Field(
        default="",
        validation_alias=AliasChoices("TENANT_HASH_SALT", "tenant_hash_salt"),
    )
    # OTel master toggle. When false, tracer is no-op (zero overhead).
    otel_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("OTEL_ENABLED", "otel_enabled"),
    )
    # OTLP collector endpoint (gRPC). Default is the standard OTel Collector port.
    otel_otlp_endpoint: str = Field(
        default="http://localhost:4317",
        validation_alias=AliasChoices("OTEL_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT"),
    )
    # When true, gRPC channel is plaintext (dev/local). In prod use TLS via OTel-managed certs.
    otel_insecure: bool = Field(
        default=True,
        validation_alias=AliasChoices("OTEL_INSECURE", "otel_insecure"),
    )
    otel_service_name: str = Field(
        default="argus",
        validation_alias=AliasChoices("OTEL_SERVICE_NAME", "otel_service_name"),
    )
    otel_environment: str = Field(
        default="development",
        validation_alias=AliasChoices("OTEL_ENVIRONMENT", "DEPLOYMENT_ENVIRONMENT"),
    )
    # Sampler ratio 0..1. 1.0 means 100% sampling (dev); production typically 0.05..0.20.
    otel_sampler_ratio: float = Field(
        default=1.0,
        validation_alias=AliasChoices("OTEL_SAMPLER_RATIO", "otel_sampler_ratio"),
    )

    @field_validator("otel_enabled", "otel_insecure", mode="before")
    @classmethod
    def coerce_otel_bool(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"true", "1", "yes", "on"}
        return bool(v)

    @field_validator("otel_sampler_ratio", mode="after")
    @classmethod
    def validate_sampler_ratio(cls, v: float) -> float:
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"OTEL_SAMPLER_RATIO must be in [0,1], got {v}")
        return v

    # Redis & Celery (Phase 5)
    redis_url: str = "redis://localhost:6379/0"
    # TLS: use ``rediss://`` in ``redis_url`` (no separate TLS toggle).
    # OAST correlator durability (Redis Streams) — ARG-061 / T01
    oast_redis_streams_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "OAST_REDIS_STREAMS_ENABLED",
            "oast_redis_streams_enabled",
        ),
    )
    oast_stream_key: str = Field(
        default="argus:oast:interactions",
        validation_alias=AliasChoices("OAST_STREAM_KEY", "oast_stream_key"),
    )
    oast_stream_group: str = Field(
        default="argus-oast-correlators",
        validation_alias=AliasChoices("OAST_STREAM_GROUP", "oast_stream_group"),
    )
    oast_stream_consumer_name: str = Field(
        default="",
        validation_alias=AliasChoices(
            "OAST_STREAM_CONSUMER_NAME",
            "oast_stream_consumer_name",
        ),
    )
    oast_stream_maxlen: int = Field(
        default=100_000,
        ge=1,
        validation_alias=AliasChoices("OAST_STREAM_MAXLEN", "oast_stream_maxlen"),
    )
    oast_stream_block_ms: int = Field(
        default=5000,
        ge=1,
        validation_alias=AliasChoices("OAST_STREAM_BLOCK_MS", "oast_stream_block_ms"),
    )

    @field_validator("oast_redis_streams_enabled", mode="before")
    @classmethod
    def coerce_oast_redis_streams_enabled(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"true", "1", "yes", "on"}
        return bool(v)

    celery_broker_url: str | None = None  # Defaults to redis_url if unset

    scan_max_concurrent: int = Field(
        default=3,
        ge=1,
        le=20,
        description="Maximum number of concurrently active scans per tenant. "
        "New scan requests that would exceed this limit are rejected with 409.",
        validation_alias=AliasChoices("SCAN_MAX_CONCURRENT", "scan_max_concurrent"),
    )

    sandbox_container_name: str = "argus-sandbox"
    sandbox_enabled: bool = False  # Enable docker exec into sandbox when True

    # F-H01 Stage 3 — Docker access transport for the single gateway
    # (src/sandbox/docker_gateway.py):
    #   socket : docker CLI against the mounted /var/run/docker.sock (default)
    #   proxy  : docker CLI against DOCKER_HOST=tcp://docker-socket-proxy:2375
    #            (docker-compose.hardened.yml)
    #   broker : POST to the Stage 4 argus-exec-broker (docker-compose.broker.yml)
    docker_transport: Literal["socket", "proxy", "broker"] = Field(
        default="socket",
        validation_alias=AliasChoices("DOCKER_TRANSPORT", "docker_transport"),
    )
    # Explicit DOCKER_HOST for the gateway's docker CLI. Usually unset (the CLI
    # reads its own env); set it when the process must target a specific daemon
    # endpoint (e.g. the socket proxy) regardless of ambient env.
    docker_host: str | None = Field(
        default=None,
        validation_alias=AliasChoices("DOCKER_HOST", "docker_host"),
    )
    # F-H01 Stage 4 — argus-exec-broker (docker_transport="broker"). Base URL of
    # the broker's HTTP API; the broker is the only holder of the socket and
    # exposes a single POST /v1/exec with a server-side allowlist.
    exec_broker_url: str = Field(
        default="http://argus-exec-broker:8080",
        validation_alias=AliasChoices("EXEC_BROKER_URL", "exec_broker_url"),
    )
    # Hard ceilings enforced by the broker (server side) and honoured by the
    # gateway client. Output is truncated past the byte cap; timeout is clamped.
    exec_broker_max_output_bytes: int = Field(
        default=4 * 1024 * 1024,
        ge=1024,
        validation_alias=AliasChoices(
            "EXEC_BROKER_MAX_OUTPUT_BYTES", "exec_broker_max_output_bytes"
        ),
    )
    # Wave 2 (R-5.3.1): evidence-capture size limits. Per-artifact cap and a
    # cumulative per-tool-run cap; oversize artifacts are truncated (with the
    # fact recorded), never silently dropped.
    evidence_max_artifact_bytes: int = Field(
        default=10 * 1024 * 1024,
        ge=0,
        validation_alias=AliasChoices("EVIDENCE_MAX_ARTIFACT_BYTES", "evidence_max_artifact_bytes"),
    )
    evidence_max_run_bytes: int = Field(
        default=50 * 1024 * 1024,
        ge=0,
        validation_alias=AliasChoices("EVIDENCE_MAX_RUN_BYTES", "evidence_max_run_bytes"),
    )
    exec_broker_max_timeout_sec: float = Field(
        default=600.0,
        ge=1.0,
        le=3600.0,
        validation_alias=AliasChoices("EXEC_BROKER_MAX_TIMEOUT_SEC", "exec_broker_max_timeout_sec"),
    )
    # Isolated LAB runner — never the production sandbox container.
    lab_runner_container_name: str = Field(
        default="argus-lab-runner",
        validation_alias=AliasChoices(
            "LAB_RUNNER_CONTAINER_NAME",
            "lab_runner_container_name",
        ),
    )
    lab_runner_timeout_sec: float = Field(
        default=120.0,
        ge=1.0,
        le=3600.0,
        validation_alias=AliasChoices(
            "LAB_RUNNER_TIMEOUT_SEC",
            "lab_runner_timeout_sec",
        ),
    )

    @field_validator("sandbox_container_name", "lab_runner_container_name", mode="after")
    @classmethod
    def _validate_container_name(cls, v: str) -> str:
        """F-H01 Stage 3: reject non-conforming container names at startup.

        A free-form container name flows straight into ``docker exec <name>``; a
        value with shell metacharacters or whitespace could be abused. Docker's
        own name rule is ``^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`` — anything else is
        a hard failure at settings-load time rather than a runtime surprise.
        """
        if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$", v or ""):
            raise ValueError(
                f"invalid container name {v!r}: must match " r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$"
            )
        return v

    lab_script_capture_max_bytes: int = Field(
        default=65536,
        ge=1024,
        le=104857600,
        validation_alias=AliasChoices(
            "LAB_SCRIPT_CAPTURE_MAX_BYTES",
            "lab_script_capture_max_bytes",
        ),
    )
    # Full Surface (scan_profile=deep) self-service: when a deep scan arrives
    # without an engagement_id/lab_lease_id, the backend auto-provisions a
    # short-lived, TARGET-SCOPED lab_unrestricted lease so the deep/lab active
    # scan + exploitation pipeline can run and produce CONFIRMED/EXPLOITED PoC.
    # The lease scope is bounded to the requested target host only.
    # Secure default: OFF. Auto-issuing an unrestricted-exploitation lease is a
    # privileged action, so it is opt-in — enable per deployment (infra/.env)
    # once the operator accepts that Full Surface runs aggressive tests against
    # the submitted target.
    deep_profile_autoprovision_lab_lease: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "DEEP_PROFILE_AUTOPROVISION_LAB_LEASE",
            "deep_profile_autoprovision_lab_lease",
        ),
    )
    deep_profile_autoprovision_ttl_hours: int = Field(
        default=8,
        ge=1,
        le=168,
        validation_alias=AliasChoices(
            "DEEP_PROFILE_AUTOPROVISION_TTL_HOURS",
            "deep_profile_autoprovision_ttl_hours",
        ),
    )
    qwythos_url: str = Field(
        default="",
        validation_alias=AliasChoices("QWYTHOS_URL", "qwythos_url"),
    )
    qwen_local_url: str = Field(
        default="",
        validation_alias=AliasChoices("QWEN_LOCAL_URL", "qwen_local_url"),
    )
    gemma_local_url: str = Field(
        default="",
        validation_alias=AliasChoices("GEMMA_LOCAL_URL", "gemma_local_url"),
    )
    lab_cloud_allowed: bool = Field(
        default=False,
        validation_alias=AliasChoices("LAB_CLOUD_ALLOWED", "lab_cloud_allowed"),
    )

    # ------------------------------------------------------------------
    # Cairn blackboard engine (§12.1). OFF by default — enabling is deliberate.
    # ------------------------------------------------------------------
    cairn_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("CAIRN_ENABLED", "cairn_enabled"),
    )
    cairn_default_engine: str = Field(
        default="pipeline",
        validation_alias=AliasChoices("CAIRN_DEFAULT_ENGINE", "cairn_default_engine"),
    )
    cairn_tick_interval_sec: int = Field(
        default=10,
        validation_alias=AliasChoices("CAIRN_TICK_INTERVAL_SEC", "cairn_tick_interval_sec"),
    )
    cairn_intent_timeout_sec: int = Field(
        default=900,
        validation_alias=AliasChoices("CAIRN_INTENT_TIMEOUT_SEC", "cairn_intent_timeout_sec"),
    )
    cairn_reason_timeout_sec: int = Field(
        default=900,
        validation_alias=AliasChoices("CAIRN_REASON_TIMEOUT_SEC", "cairn_reason_timeout_sec"),
    )
    cairn_explore_timeout_sec: int = Field(
        default=1800,
        validation_alias=AliasChoices("CAIRN_EXPLORE_TIMEOUT_SEC", "cairn_explore_timeout_sec"),
    )
    # CLI parity drivers (claude/codex/pi) — only usable under lab_unrestricted AND
    # when this flag is on; default off keeps them fail-closed in production.
    cairn_cli_drivers_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("CAIRN_CLI_DRIVERS_ENABLED", "cairn_cli_drivers_enabled"),
    )
    # Local (host-process) execution backend — only under lab_unrestricted; runs the
    # agent with the current user's privileges WITHOUT a sandbox. Default off.
    cairn_local_execution_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "CAIRN_LOCAL_EXECUTION_ENABLED", "cairn_local_execution_enabled"
        ),
    )

    # ------------------------------------------------------------------
    # Phase 15 — AWS dual local LLM (WhiteRabbitNeo + qwythos).
    # ------------------------------------------------------------------
    # Fail-closed cloud switch: when True, cloud fallback is treated as empty for
    # EVERY task (report tasks included), so a dual-local-LLM deployment never
    # reaches a cloud adapter. Default False preserves existing behaviour; the AWS
    # profile sets ARGUS_LLM_CLOUD_DISABLED=true.
    llm_cloud_disabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("ARGUS_LLM_CLOUD_DISABLED", "llm_cloud_disabled"),
    )
    # Granular exception to ``llm_cloud_disabled`` (WRB-001 vs. report generation).
    # Report generation is an explicit carve-out: executive summary, cost summary,
    # remediation plan and closure assessment are the mandatory Valhalla LLM outputs
    # and are permitted on the cloud report LLM even when ``llm_cloud_disabled`` is on
    # (which stays a hard fail-closed for pentest analysis tasks — those are never in
    # the cloud-fallback set). Set False for a fully air-gapped deployment that must
    # ship honest drafts instead of LLM conclusions.
    llm_cloud_enabled_for_reports: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_LLM_CLOUD_ENABLED_FOR_REPORTS",
            "llm_cloud_enabled_for_reports",
        ),
    )
    # qwythos — the second local reasoner (structured / long-context). qwythos_url
    # already exists above; these add model/context/key/timeout.
    qwythos_model: str = Field(
        default="Qwen/qwythos-32B",
        validation_alias=AliasChoices("QWYTHOS_MODEL", "qwythos_model"),
    )
    qwythos_max_context: int = Field(
        default=32768,
        validation_alias=AliasChoices("QWYTHOS_MAX_CONTEXT", "qwythos_max_context"),
    )
    qwythos_timeout_sec: int = Field(
        default=1800,
        validation_alias=AliasChoices("QWYTHOS_TIMEOUT_SEC", "qwythos_timeout_sec"),
    )

    @model_validator(mode="after")
    def _validate_cairn_timeouts(self) -> Self:
        """Port D-02: server timeouts must exceed the tick interval."""
        if self.cairn_intent_timeout_sec <= self.cairn_tick_interval_sec:
            raise ValueError(
                "cairn_intent_timeout_sec must be greater than cairn_tick_interval_sec"
            )
        if self.cairn_reason_timeout_sec <= self.cairn_tick_interval_sec:
            raise ValueError(
                "cairn_reason_timeout_sec must be greater than cairn_tick_interval_sec"
            )
        return self

    # ARG-044 — Intelligence ingest (EPSS / KEV)
    # When True, the daily EPSS / KEV refresh tasks short-circuit and the
    # inline EPSS / KEV clients return ``None`` / ``False`` rather than
    # contacting external APIs. Operators are expected to seed the
    # ``epss_scores`` / ``kev_catalog`` tables out-of-band (e.g. via a
    # mirror import). Required for air-gapped on-prem deployments.
    intel_airgap_mode: bool = Field(
        default=False,
        validation_alias=AliasChoices("INTEL_AIRGAP_MODE", "intel_airgap_mode"),
    )

    @field_validator("intel_airgap_mode", mode="before")
    @classmethod
    def coerce_intel_airgap_mode(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in ("true", "1", "yes", "on")
        return bool(v)

    # Dev-only: POST /sandbox/python. Not a security boundary. Requires DEBUG=true
    # too — the router refuses to run unless both are enabled. Env:
    # ARGUS_SANDBOX_PYTHON_ENABLED (true/1).
    argus_sandbox_python_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_SANDBOX_PYTHON_ENABLED",
            "argus_sandbox_python_enabled",
        ),
    )

    @field_validator("argus_sandbox_python_enabled", mode="before")
    @classmethod
    def coerce_argus_sandbox_python_enabled(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in ("true", "1", "yes", "on")
        return bool(v)

    # F-M04: fail-closed integrity check for the runtime Jinja2 prompt templates
    # (src/orchestration/prompts/*.j2). The PromptLoader verifies each template
    # against the committed SHA-256 manifest at init and raises (aborting the
    # scan) on any drift. Default True → secure by default; the committed
    # manifest is kept in sync by the drift-guard test. Operators may opt out on
    # a dev box with ARGUS_PROMPT_INTEGRITY_ENABLED=false (unset/empty stays on).
    prompt_integrity_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_PROMPT_INTEGRITY_ENABLED",
            "prompt_integrity_enabled",
        ),
    )

    @field_validator("prompt_integrity_enabled", mode="before")
    @classmethod
    def coerce_prompt_integrity_enabled(cls, v: object) -> bool:
        # Fail-closed: unset/empty resolves to the secure default (enabled). Only
        # an explicit falsey token disables the check.
        if v is None or v == "":
            return True
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in ("true", "1", "yes", "on")
        return bool(v)

    # F-M04 (companion): opt-OUT switch for the Ed25519 prompt-catalog startup
    # verification driven by ``main._verify_prompt_catalog`` (see main.lifespan).
    # The secure default is False → the signed prompt catalog is verified on
    # every boot (fail-closed). Operators may skip it on a dev box with
    # ARGUS_SKIP_PROMPT_VERIFICATION=true; unset/empty stays secure (verify ON).
    # Declared here because main.py has referenced ``settings.skip_prompt_
    # verification`` since the F-M04 hardening (58ebc22) without a backing field,
    # which made every fresh-image boot abort with AttributeError.
    skip_prompt_verification: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_SKIP_PROMPT_VERIFICATION",
            "SKIP_PROMPT_VERIFICATION",
            "skip_prompt_verification",
        ),
    )

    @field_validator("skip_prompt_verification", mode="before")
    @classmethod
    def coerce_skip_prompt_verification(cls, v: object) -> bool:
        # Fail-closed: unset/empty resolves to the secure default (do NOT skip →
        # verify). Only an explicit truthy token disables verification.
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in ("true", "1", "yes", "on")
        return bool(v)

    # F-M05: wire the ABAC engine into request handling as an *opt-in* authZ
    # layer on top of the existing authN. ``abac_enabled`` is the master switch
    # (default off → require_access() is a no-op passthrough, zero behaviour
    # change). When enabled but ``abac_enforce`` is off, the dependency runs in
    # *advisory* mode: it logs the decision (observability) but never blocks —
    # letting operators see what WOULD be denied before turning on enforcement.
    # With both enabled, a deny raises HTTP 403. Env: ARGUS_ABAC_ENABLED,
    # ARGUS_ABAC_ENFORCE (true/1).
    abac_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("ARGUS_ABAC_ENABLED", "abac_enabled"),
    )
    abac_enforce: bool = Field(
        default=False,
        validation_alias=AliasChoices("ARGUS_ABAC_ENFORCE", "abac_enforce"),
    )
    # Fallback role when the authenticated principal carries no ``role`` claim.
    # Defaults to ``org_admin`` so advisory/enforce mode mirrors today's
    # "authenticated == full access" reality and does not produce spurious
    # denials until real role plumbing lands. Env: ARGUS_ABAC_DEFAULT_ROLE.
    abac_default_role: str = Field(
        default="org_admin",
        validation_alias=AliasChoices("ARGUS_ABAC_DEFAULT_ROLE", "abac_default_role"),
    )

    @field_validator("abac_enabled", "abac_enforce", mode="before")
    @classmethod
    def coerce_abac_flags(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in ("true", "1", "yes", "on")
        return bool(v)

    # Admin API — when set, admin endpoints require X-Admin-Key header
    admin_api_key: str | None = None

    # ISS-T20-003 Phase 1 (B6-T08) — bcrypt admin + cookie-session.
    # ``admin_auth_mode`` controls the dual-mode :func:`require_admin`:
    #   * ``cookie`` — legacy ``X-Admin-Key`` shim only;
    #   * ``session`` — new cookie-session only (rejects the legacy header);
    #   * ``both`` — cookie-session first, fall back to ``X-Admin-Key`` shim
    #                (default during the migration window).
    admin_auth_mode: Literal["cookie", "session", "both"] = Field(
        default="both",
        validation_alias=AliasChoices("ADMIN_AUTH_MODE", "admin_auth_mode"),
    )
    # Session lifetime in seconds (sliding window; 12 h by default).
    admin_session_ttl_seconds: int = Field(
        default=43200,
        ge=60,
        validation_alias=AliasChoices("ADMIN_SESSION_TTL_SECONDS", "admin_session_ttl_seconds"),
    )
    # Per-IP login-rate-limit knobs (token-bucket; 10 req/min by default).
    admin_login_rate_limit_per_minute: int = Field(
        default=10,
        ge=1,
        validation_alias=AliasChoices(
            "ADMIN_LOGIN_RATE_LIMIT_PER_MINUTE",
            "admin_login_rate_limit_per_minute",
        ),
    )
    # ISS-T20-003 hardening (Alembic 030) — server-side HMAC pepper used to
    # hash admin session ids at rest:
    #   ``session_token_hash = sha256(pepper || raw_token)``.
    # Generate with: python -c "import secrets; print(secrets.token_urlsafe(48))"
    # When unset AND ``admin_auth_mode`` ∈ {session, both}, session-mode logins
    # refuse with HTTP 503 and the resolver returns ``None``; cookie-mode keeps
    # working as the fail-safe so a forgotten config knob never bricks admin
    # access entirely.
    admin_session_pepper: str = Field(
        default="",
        validation_alias=AliasChoices("ADMIN_SESSION_PEPPER", "admin_session_pepper"),
    )
    # NOTE — ``ADMIN_SESSION_LEGACY_RAW_WRITE`` /
    # ``ADMIN_SESSION_LEGACY_RAW_FALLBACK`` (the 030 → 031 grace-window
    # toggles) were removed in Cycle 7 / C7-T07 (ISS-T20-003 Phase 2c)
    # alongside Alembic 031 dropping ``admin_sessions.session_id``. The
    # resolver now looks up by ``session_token_hash`` only; sessions
    # minted before Alembic 030 are unreachable and must be re-issued.
    # Optional bootstrap admin — populated idempotently on app startup. The
    # password hash MUST be a pre-computed bcrypt hash (passlib format,
    # rounds >= 12). Plaintext is NEVER accepted, never logged, and never
    # written to disk by the bootstrap path.
    admin_bootstrap_subject: str | None = Field(
        default=None,
        validation_alias=AliasChoices("ADMIN_BOOTSTRAP_SUBJECT", "admin_bootstrap_subject"),
    )
    admin_bootstrap_password_hash: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "ADMIN_BOOTSTRAP_PASSWORD_HASH", "admin_bootstrap_password_hash"
        ),
    )
    admin_bootstrap_role: Literal["operator", "admin", "super-admin"] = Field(
        default="super-admin",
        validation_alias=AliasChoices("ADMIN_BOOTSTRAP_ROLE", "admin_bootstrap_role"),
    )
    admin_bootstrap_tenant_id: str | None = Field(
        default=None,
        validation_alias=AliasChoices("ADMIN_BOOTSTRAP_TENANT_ID", "admin_bootstrap_tenant_id"),
    )

    # ISS-T20-003 Phase 2 (C7-T01) — MFA / TOTP for admin auth.
    # ``ADMIN_MFA_KEYRING`` is a CSV of base64 Fernet keys, NEWEST FIRST.
    # Generate one key with::
    #     python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    # Rotation cookbook: prepend the new key, deploy; secrets re-encrypt
    # opportunistically on the next ``verify_totp``; drop the oldest key
    # after ≥ 90 days. Empty string disables the encryption layer entirely
    # — acceptable in dev/test, fatal in production once any admin is
    # MFA-enrolled (the DAO refuses to load with no keyring).
    admin_mfa_keyring: str = Field(
        default="",
        validation_alias=AliasChoices("ADMIN_MFA_KEYRING", "admin_mfa_keyring"),
    )
    # Sliding window after which a fresh MFA challenge is required for
    # sensitive admin actions. 12 h matches ``admin_session_ttl_seconds``.
    admin_mfa_reauth_window_seconds: int = Field(
        default=43200,
        ge=60,
        validation_alias=AliasChoices(
            "ADMIN_MFA_REAUTH_WINDOW_SECONDS",
            "admin_mfa_reauth_window_seconds",
        ),
    )
    # Roles for which MFA is mandatory at the policy layer. CSV-from-env
    # (``ADMIN_MFA_ENFORCE_ROLES=super-admin,admin``). Default mirrors the
    # most privileged role only; broaden via env once enrollment workflows
    # land in C7-T03/C7-T04. Values are normalised to the canonical hyphen
    # form (``super_admin`` → ``super-admin``).
    admin_mfa_enforce_roles: list[str] = Field(
        default_factory=lambda: ["super-admin"],
        validation_alias=AliasChoices("ADMIN_MFA_ENFORCE_ROLES", "admin_mfa_enforce_roles"),
    )

    @field_validator("admin_mfa_keyring", mode="after")
    @classmethod
    def validate_admin_mfa_keyring(cls, v: str) -> str:
        """Fail fast on a malformed Fernet keyring without leaking key bytes.

        Empty / whitespace-only input is allowed (MFA layer is disabled);
        any other value MUST be a CSV of base64-url Fernet keys that
        :class:`cryptography.fernet.Fernet` can load. We verify each key
        constructs successfully but never log the key material itself —
        only the index of the bad entry and a generic shape error.
        """
        raw = (v or "").strip()
        if not raw:
            return ""

        from cryptography.fernet import Fernet

        keys = [k.strip() for k in raw.split(",") if k.strip()]
        if not keys:
            return ""

        for idx, key in enumerate(keys):
            try:
                Fernet(key.encode("ascii"))
            except (ValueError, TypeError) as exc:
                logger = logging.getLogger("src.core.config")
                logger.error(
                    "admin_mfa_keyring_invalid",
                    extra={
                        "event": "argus.config.admin_mfa_keyring_invalid",
                        "key_index": idx,
                        "key_count": len(keys),
                        "reason": exc.__class__.__name__,
                    },
                )
                raise ValueError(
                    f"ADMIN_MFA_KEYRING entry #{idx} is not a valid Fernet "
                    "key (expected url-safe base64, 32 bytes decoded). "
                    "Re-generate with: "
                    'python -c "from cryptography.fernet import Fernet; '
                    'print(Fernet.generate_key().decode())"'
                ) from None

        return ",".join(keys)

    @field_validator("admin_mfa_enforce_roles", mode="before")
    @classmethod
    def parse_admin_mfa_enforce_roles(cls, v: object) -> list[str]:
        """Accept CSV-from-env or a list/tuple; normalise to canonical roles.

        Pydantic v2 does not auto-split ``ADMIN_MFA_ENFORCE_ROLES=a,b`` into
        ``list[str]``; we do it here. Underscore variants (``super_admin``)
        are normalised to the hyphenated canon used everywhere else
        (mirrors :meth:`normalize_admin_bootstrap_role`).
        """
        if v is None or v == "":
            return ["super-admin"]
        if isinstance(v, (list, tuple)):
            items: list[str] = [str(x).strip() for x in v if str(x).strip()]
        else:
            items = [p.strip() for p in str(v).split(",") if p.strip()]

        canon: list[str] = []
        seen: set[str] = set()
        for raw in items:
            r = raw.lower()
            if r in ("super_admin", "superadmin", "super-admin"):
                role = "super-admin"
            elif r in ("admin", "operator"):
                role = r
            else:
                continue
            if role not in seen:
                seen.add(role)
                canon.append(role)

        return canon or ["super-admin"]

    @field_validator("admin_auth_mode", mode="before")
    @classmethod
    def normalize_admin_auth_mode(cls, v: object) -> str:
        if v is None or (isinstance(v, str) and not str(v).strip()):
            return "both"
        s = str(v).strip().lower()
        if s in ("cookie", "session", "both"):
            return s
        return "both"

    @field_validator("admin_bootstrap_role", mode="before")
    @classmethod
    def normalize_admin_bootstrap_role(cls, v: object) -> str:
        if v is None or (isinstance(v, str) and not str(v).strip()):
            return "super-admin"
        s = str(v).strip().lower()
        if s in ("super_admin", "superadmin", "super-admin"):
            return "super-admin"
        if s in ("admin", "operator"):
            return s
        return "super-admin"

    # ── SMTP / Email (admin password reset) ───────────────────────────────────
    # Gmail SMTP: smtp.gmail.com:587 with app password.
    # Other providers: set SMTP_HOST / SMTP_PORT accordingly.
    # When SMTP_HOST is empty (default), email sending is disabled and
    # password-reset request returns 503.
    smtp_host: str = Field(
        default="smtp.gmail.com",
        validation_alias=AliasChoices("SMTP_HOST", "smtp_host"),
    )
    smtp_port: int = Field(
        default=587,
        ge=1,
        le=65535,
        validation_alias=AliasChoices("SMTP_PORT", "smtp_port"),
    )
    smtp_user: str = Field(
        default="",
        validation_alias=AliasChoices("SMTP_USER", "smtp_user"),
    )
    smtp_password: str = Field(
        default="",
        validation_alias=AliasChoices("SMTP_PASSWORD", "smtp_password"),
    )
    smtp_from: str = Field(
        default="",
        validation_alias=AliasChoices("SMTP_FROM", "smtp_from"),
    )
    smtp_use_tls: bool = Field(
        default=True,
        validation_alias=AliasChoices("SMTP_USE_TLS", "smtp_use_tls"),
    )
    # ── Resend (transactional customer email — Block 4.7) ─────────────────────
    # Report-ready / quota-low / purchase-confirmation emails via Resend HTTP API.
    # When RESEND_API_KEY is empty, sending is disabled (no-op + log).
    resend_api_key: str = Field(
        default="",
        validation_alias=AliasChoices("RESEND_API_KEY", "resend_api_key"),
    )
    resend_from_email: str = Field(
        default="Ragnarok <noreply@svalbard.ca>",
        validation_alias=AliasChoices("RESEND_FROM_EMAIL", "resend_from_email"),
    )
    # Public base URL used to build report view links in emails (falls back to
    # VERCEL_FRONTEND_URL). E.g. https://ragnarok.svalbard.ca
    public_report_base_url: str = Field(
        default="",
        validation_alias=AliasChoices("PUBLIC_REPORT_BASE_URL", "public_report_base_url"),
    )
    # ── Stripe (scan-credit purchase — Block 4.6) ─────────────────────────────
    # When STRIPE_SECRET_KEY is empty, checkout returns a stub route (no charge).
    stripe_secret_key: str = Field(
        default="",
        validation_alias=AliasChoices("STRIPE_SECRET_KEY", "stripe_secret_key"),
    )
    stripe_webhook_secret: str = Field(
        default="",
        validation_alias=AliasChoices("STRIPE_WEBHOOK_SECRET", "stripe_webhook_secret"),
    )
    # Stripe Price id for one extra scan credit (recurring or one-time price).
    stripe_extra_scan_price_id: str = Field(
        default="",
        validation_alias=AliasChoices("STRIPE_EXTRA_SCAN_PRICE_ID", "stripe_extra_scan_price_id"),
    )
    # Password-reset token TTL in minutes (default 30).
    admin_reset_token_ttl_minutes: int = Field(
        default=30,
        ge=5,
        le=1440,
        validation_alias=AliasChoices(
            "ADMIN_RESET_TOKEN_TTL_MINUTES", "admin_reset_token_ttl_minutes"
        ),
    )

    # Recon Module (Phase 8)
    recon_tools_timeout: int = 300
    # Optional path to xsstrike.py on the host (see plugins/tools/xsstrike). Env: XSSTRIKE_SCRIPT_PATH
    xsstrike_script_path: str | None = None
    recon_max_concurrent_jobs: int = 5
    # VA active scan / sandbox (OWASP-002): max concurrent async tool runs
    active_scan_max_concurrent_jobs: int = 10
    # Active-scan concurrency when the ambient execution mode is lab_unrestricted
    # (deep authorized runs). Production/quick keep active_scan_max_concurrent_jobs.
    # Env: ACTIVE_SCAN_LAB_MAX_CONCURRENT_JOBS.
    active_scan_lab_max_concurrent_jobs: int = 50
    active_scan_max_capture_bytes: int = 4 * 1024 * 1024
    # OWASP-004 — VA active scan phase (dalfox/ffuf/sqlmap); sqlmap off by default
    sqlmap_va_enabled: bool = False
    # sqlmap depth for the VA active-injection pass. 1/1 is conservative (fast,
    # finds trivial injections); raise toward 5/3 for a thorough "maximum
    # pentest" sweep on an authorized lab target (more params/places/techniques,
    # slower). Env: SQLMAP_VA_LEVEL (1..5) / SQLMAP_VA_RISK (1..3).
    sqlmap_va_level: int = Field(
        default=1, ge=1, le=5, validation_alias=AliasChoices("SQLMAP_VA_LEVEL", "sqlmap_va_level")
    )
    sqlmap_va_risk: int = Field(
        default=1, ge=1, le=3, validation_alias=AliasChoices("SQLMAP_VA_RISK", "sqlmap_va_risk")
    )
    # HTTP codes sqlmap must NOT abort on (``--ignore-code``). A login answers a
    # failed attempt with 401/403; without ignoring them sqlmap bails before
    # testing the injection that flips the code to 200 — so auth-bypass SQLi goes
    # undetected. Empty disables. Env: SQLMAP_VA_IGNORE_CODES.
    sqlmap_va_ignore_codes: str = Field(
        default="401,403",
        validation_alias=AliasChoices("SQLMAP_VA_IGNORE_CODES", "sqlmap_va_ignore_codes"),
    )
    # Block 1.2/1.3 — gate evidence-less placeholder findings ("unknown finding",
    # fingerprint-only hits) and collapse duplicates before reporting. Env:
    # FINDING_EVIDENCE_GATE_ENABLED. Disable only to debug raw producer output.
    finding_evidence_gate_enabled: bool = True
    # WP D — fail-closed governance scope gate at scan start. Inert unless the scan
    # carries a ``governance_engagement_id`` (ScanOptions), so the default-on posture
    # changes no existing behavior; set False to hard-disable the gate entirely.
    # Env: GOVERNANCE_SCOPE_ENFORCEMENT_ENABLED.
    governance_scope_enforcement_enabled: bool = True
    # Wave 3 (R-5.1.2) — let the artifact-driven evidence arbiter adjudicate
    # each finding's EvidenceTier at persistence, capping any tier the collected
    # artifacts do not justify (cap-only; in-domain findings only). When False
    # the arbiter still runs in *shadow* (verdict computed and logged) but the
    # model-assigned tier is persisted unchanged — use shadow to measure the
    # before/after distribution before enforcing. Env: EVIDENCE_ARBITER_ENFORCED.
    evidence_arbiter_enforced: bool = True
    # Wave 5 (R-9.1/R-9.3) — capture the full prompt/response TEXT of each LLM
    # invocation (not just hashes) into object storage for the training dataset.
    # Off by default: text capture is governed by tenant policy + retention and
    # widens the data-leak surface, so it is strictly opt-in. When on, text is
    # redacted (src/evidence/redaction.py) BEFORE it ever reaches storage, hashed
    # over the redacted bytes, and only the object key is kept on the telemetry
    # row — target data never leaves the perimeter. Env: LLM_TELEMETRY_STORE_TEXT.
    llm_telemetry_store_text: bool = False
    # Wave 5 — per-tenant authorization for text capture (R-9.3: "governed by
    # tenant policy"). The switch above is only the master kill-switch; capture
    # additionally requires the tenant to be explicitly allow-listed here.
    # Comma-separated tenant ids; "*" opts in every tenant (single-tenant / lab
    # deployments). Empty (default) = capture for NO tenant (fail-closed), so
    # flipping the global flag alone never starts storing any tenant's text.
    # Env: LLM_TELEMETRY_TEXT_TENANT_ALLOWLIST.
    llm_telemetry_text_tenant_allowlist: str = ""
    # Wave 5 (R-9.4) — persist the FULL multi-step ReAct reasoning trace (not just
    # the summary scalars) so the most valuable part — the intermediate steps — is
    # available for analysis and possible training. Off by default: it adds a DB
    # write per ReAct run. The scalar metadata row is cheap; the step CONTENT is
    # stored only when text capture is also authorized for the tenant (reuses the
    # redact-then-store path above). Env: REACT_TRACE_PERSIST.
    react_trace_persist: bool = False
    # Wave 5 (R-9.5) — at scan finalisation, compute the full-pipeline eval metric
    # snapshot (arbiter confirmed/rejected rates + structured-parse rates) and emit
    # it as a structured log line so the product metrics are observable beyond the
    # Quick comparison report. Off by default. Env: EVAL_METRICS_SNAPSHOT.
    eval_metrics_snapshot: bool = False
    # Wave 5 (R-9.9) — enforce structured output (a JSON schema) on the primary
    # WRB/local path instead of relying on post-hoc regex parsing. The exact
    # request field is server-dependent, so the dialect is explicit:
    #   "off"         — send no structured-output field (default; safe everywhere);
    #   "json_object" — response_format={"type":"json_object"} (generic JSON mode);
    #   "guided_json" — vLLM guided decoding (adds guided_json=<schema>);
    #   "llama_schema"— llama.cpp server (response_format={"type":"json_object",
    #                   "schema":<schema>}).
    # Keep "off" until the deployment confirms its server accepts the chosen
    # dialect (a wrong field can 400 the request). Env: LLM_STRUCTURED_OUTPUT_MODE.
    llm_structured_output_mode: str = "off"
    # Wave 5 (R-9.16/R-9.18) — the active fine-tuned model variant selected by
    # routing. Empty = use the base model. Switching this value is the rollback /
    # promotion mechanism: it is CONFIG, not code, so a variant can be rolled back
    # without downtime. A variant is only eligible once it passed the reference set
    # (R-9.17; see src/llm/model_variants.ReferenceGate). Env: LLM_ACTIVE_MODEL_VARIANT.
    llm_active_model_variant: str = ""
    # Wave 5 (R-9.13) — apply self-consistency (multi-sample majority vote) to the
    # exploitability verdict, which feeds a finding's provability. Off by default:
    # it multiplies the LLM cost of that decision. When on, the verdict is drawn
    # self_consistency_samples times at rising temperatures and decided by consensus.
    # Env: SELF_CONSISTENCY_TIER_DECISIONS / SELF_CONSISTENCY_SAMPLES.
    self_consistency_tier_decisions: bool = False
    self_consistency_samples: int = 3
    # Block 2 — run DNS/email-security recon (SPF/DMARC/DKIM, DNSSEC, AXFR,
    # subdomains, breach) in the recon phase. Env: DNS_SECURITY_RECON_ENABLED.
    dns_security_recon_enabled: bool = True
    # Track B — attach the strict, evidence-based WSTG v4.2 coverage report
    # (src/reports/wstg_gate + wstg_plan) to the canonical snapshot, alongside
    # the legacy tool-heuristic coverage. Additive/opt-in.
    # Env: WSTG_STRICT_GATE_ENABLED. Enabled by default so every report carries a
    # methodology-versioned WSTG v4.2 coverage block (fixes the historical
    # ``wstg: null`` — the block was silently skipped when this defaulted off).
    wstg_strict_gate_enabled: bool = True
    # Query XposedOrNot (free, keyless breach API) for collected emails during
    # recon, alongside HIBP. Off by default to avoid unexpected external calls.
    # Env: XPOSEDORNOT_ENABLED.
    xposedornot_enabled: bool = False
    # Aggressive argv merge from ``data/tool_configs.json`` (extra flags / payload wordlists).
    # Default false so unit tests and CI keep stable argv; set VA_AGGRESSIVE_SCAN=true in prod.
    va_aggressive_scan: bool = False
    # Worker-side reflected XSS probe (httpx); runs after VA active scan when sandbox + target.
    va_custom_xss_poc_enabled: bool = True
    # XSS-006 — dedicated XSS engine (payload repos, headless verification, caps). Env: XSS_*.
    xss_payload_repos: str = ""
    # Optional JSON array of payload strings (HTTP GET once, merged into all context buckets). Env: XSS_PAYLOAD_COLLECTION_URL
    xss_payload_collection_url: str = ""
    # Legacy seconds-based cap; prefer xss_playwright_timeout_ms for Playwright navigation.
    xss_verification_headless_timeout: int = 15
    xss_max_payloads_per_param: int = 50
    # XSS_VERIFICATION_ENABLED — headless Playwright XSS verification (T3).
    xss_verification_enabled: bool = True
    # VA_DOM_XSS_SWEEP_ENABLED — proactive headless-browser DOM-XSS sweep over SPA
    # sinks (hash-route / query) with canary payloads, independent of server
    # reflection. Catches client-side DOM XSS (e.g. Angular bypassSecurityTrustHtml)
    # that the reflection-gated verifier cannot. On by default; same Chromium as the
    # reflected-XSS verifier (no new dependency).
    va_dom_xss_sweep_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("VA_DOM_XSS_SWEEP_ENABLED", "va_dom_xss_sweep_enabled"),
    )
    # XSS_PLAYWRIGHT_TIMEOUT or XSS_PLAYWRIGHT_TIMEOUT_MS (milliseconds).
    xss_playwright_timeout_ms: int = Field(
        default=5000,
        validation_alias=AliasChoices(
            "XSS_PLAYWRIGHT_TIMEOUT",
            "XSS_PLAYWRIGHT_TIMEOUT_MS",
        ),
    )
    # Deprecated: use xss_verification_enabled. Kept for backward-compatible env parsing only.
    xss_browser_verification_enabled: bool = False
    xss_context_detection_enabled: bool = True
    # Optional Playwright PNG + response_snippet enrichment for XSS / open-redirect PoCs (POC-003).
    # Requires ``playwright`` + browser install; off by default. Env: VA_POC_PLAYWRIGHT_SCREENSHOT_ENABLED.
    va_poc_playwright_screenshot_enabled: bool = False
    # POC-004 — embed PoC screenshot as <img> in tier HTML/PDF (inflates size); link-only by default.
    # Env: REPORT_POC_EMBED_SCREENSHOT_INLINE
    report_poc_embed_screenshot_inline: bool = False
    # RPT / Valhalla — отображаемое имя исполнителя на титульном листе отчёта.
    # Env: REPORT_EXECUTOR_DISPLAY_NAME
    report_executor_display_name: str = "Ragnarok Security"
    # ── Ragnarøk report brand (F1.6 / D4) ──────────────────────────────────
    # Customer-visible product/company identity on every document cover, page
    # footer and email. Defaults mirror the reference deliverables; tenant
    # overrides are layered in ``build_ragnarok_context``. No brand literal may
    # remain in the renderers — they read ``ctx["brand"]`` only. Env vars are the
    # upper-cased field names (e.g. REPORT_BRAND_PRODUCT).
    report_brand_product: str = "Ragnarøk"
    report_brand_company: str = "Svalbard Security"
    report_brand_website: str = "svalbard.ca"
    report_brand_product_url: str = "ragnarok.svalbard.ca"
    report_brand_email: str = "info@svalbard.ca"
    report_brand_linkedin: str = "wearesvalbard"
    report_brand_x: str = "@wearesvalbard"
    report_brand_instagram: str = "@wearesvalbard"
    #: Confidentiality paragraph printed on every cover; ``{client}`` is filled
    #: with the resolved client name at render time.
    report_brand_confidentiality: str = (
        "This document contains confidential security assessment findings prepared "
        "for {client} only. Distribution is restricted."
    )
    # Phase 14.3 — require every factual report paragraph to carry a [CL-…]/[E-…]
    # evidence reference (enforced by prose_gate). Default False: references are
    # minted (evidence_references) but not yet emitted into free LLM prose, so
    # enforcing would block current reports. Operators who emit references can opt in.
    # Env: REPORT_REQUIRE_PROSE_REFERENCES
    report_require_prose_references: bool = False
    # F1.8 — legacy per-format generators (generate_pdf/html/json/md/csv) on the
    # customer tiers (Midgard/Asgard). The Ragnarøk nine-file bundle (F1.2) is now
    # the sole customer deliverable and downloads serve its stored bytes; the legacy
    # single-file objects only duplicate those full_report rows. Kept TRUE for one
    # release (no behaviour change) so an operator can disable them before the code
    # is deleted; Valhalla is never gated here (its canonical/companion CSVs depend
    # on this path). Env: REPORT_LEGACY_CUSTOMER_FORMATS_ENABLED
    report_legacy_customer_formats_enabled: bool = True
    # F6.1 — fail-closed release gate on the nine-file Ragnarøk customer bundle, for
    # EVERY tier (schema validity, nine-file completeness, cross-format parity,
    # tier-leak / forbidden-string scan, three PDFs ≥ 2 pages). When enabled (default),
    # any blocker marks the report ``failed`` and suppresses the customer email — a
    # report the pipeline cannot certify never reaches the customer (rule 3). Blockers
    # are always computed and logged; this flag only controls enforcement, so an
    # operator can watch the gate before switching it to fail-closed in a new
    # environment. Env: RAGNAROK_RELEASE_GATE_ENABLED
    ragnarok_release_gate_enabled: bool = True
    # F6.4 — HMAC-SHA256 secret for the signed customer document links in the bundle
    # email (``scan_id|document|format|exp``, 7-day TTL). When empty the email omits
    # the document links and carries only the results-page link (never dead links).
    # Env: REPORT_LINK_SIGNING_KEY
    report_link_signing_key: str = Field(
        default="",
        validation_alias=AliasChoices("REPORT_LINK_SIGNING_KEY", "report_link_signing_key"),
    )
    # VA-007 — after vuln findings, exploitation phase may enqueue Celery sqlmap (policy + approval)
    va_exploit_aggressive_enabled: bool = False
    # ── Self-hosted stack feature flags (PROMPT-selfhosted-stack-DETAILED Part IV) ──
    # All default TRUE ("Флаги (все TRUE)"): the flag only enables the capability;
    # execution mode + scope + tool-approval policy still gate intrusiveness and
    # egress (WRB-001). A scanner whose binary/service is absent skips gracefully.
    # Env var = UPPER_SNAKE of the field name.
    scanner_nuclei_enabled: bool = True  # Env: SCANNER_NUCLEI_ENABLED
    dast_zap_enabled: bool = True  # Env: DAST_ZAP_ENABLED
    dast_burp_enabled: bool = True  # Env: DAST_BURP_ENABLED (free Dastardly default)
    osint_spiderfoot_enabled: bool = True  # Env: OSINT_SPIDERFOOT_ENABLED
    # SpiderFoot external/active modules hit third-party APIs — still scope-gated.
    spiderfoot_external_modules_enabled: bool = True  # Env: SPIDERFOOT_EXTERNAL_MODULES_ENABLED
    nuclei_selfhosted_oast_enabled: bool = True  # Env: NUCLEI_SELFHOSTED_OAST_ENABLED
    monitoring_wazuh_enabled: bool = True  # Env: MONITORING_WAZUH_ENABLED (service, API-only)
    auth_keycloak_oidc_enabled: bool = True  # Env: AUTH_KEYCLOAK_OIDC_ENABLED (OIDC overlay)
    secrets_bitwarden_enabled: bool = True  # Env: SECRETS_BITWARDEN_ENABLED (vault, API-only)
    lab_pihole_dns_enabled: bool = True  # Env: LAB_PIHOLE_DNS_ENABLED (lab DNS evidence)
    # VA-002 — append LLM-suggested active-scan argv after deterministic plan (requires LLM keys)
    va_ai_plan_enabled: bool = False
    # Char caps for VA-pipeline LLM prompts (src/recon/vulnerability_analysis/
    # pipeline.py): ``va_prompt_truncate_chars`` trims the per-task bundle JSON,
    # ``va_prompt_max_chars`` the larger full-model JSON. Previously referenced
    # but NOT declared here → AttributeError whenever that staged-prompt path ran
    # (a latent crash). Declared fail-safe; the WRB adapter still trims the final
    # prompt to the real context window. Env: VA_PROMPT_TRUNCATE_CHARS / VA_PROMPT_MAX_CHARS.
    va_prompt_truncate_chars: int = Field(
        default=24000,
        ge=1000,
        validation_alias=AliasChoices("VA_PROMPT_TRUNCATE_CHARS", "va_prompt_truncate_chars"),
    )
    va_prompt_max_chars: int = Field(
        default=48000,
        ge=1000,
        validation_alias=AliasChoices("VA_PROMPT_MAX_CHARS", "va_prompt_max_chars"),
    )
    va_active_scan_tool_timeout_sec: float = 120.0
    # Slow-CPU headroom: a single global multiplier applied to every active-scan
    # tool timeout (and the MCP runner's default injection timeout). On CPU-only
    # WhiteRabbitNeo / sandbox hosts, tools such as sqlmap/nuclei/testssl need
    # far more wall-clock than the base defaults, and a premature kill surfaces as
    # a ``timeout`` tool-health failure. Raise this (e.g. 4.0) so phases finish
    # instead of erroring on time. Env: TOOL_TIMEOUT_MULTIPLIER.
    tool_timeout_multiplier: float = Field(
        default=1.0,
        ge=0.1,
        le=100.0,
        validation_alias=AliasChoices(
            "TOOL_TIMEOUT_MULTIPLIER",
            "tool_timeout_multiplier",
        ),
    )
    # KAL-004 — recon hooks (whatweb / nikto / TLS probe); ssl probe needs headroom
    va_whatweb_timeout_sec: float = 90.0
    va_nikto_timeout_sec: float = 180.0
    va_ssl_probe_timeout_sec: float = 300.0
    ffuf_va_wordlist_path: str = ""
    # KAL-005 — feroxbuster (time cap + operator-chosen small wordlists in sandbox)
    va_ferox_time_limit_sec: int = 90
    va_ferox_wordlist_max_lines: int = 5000
    # KAL-005 — recon DNS sandbox (max apex domains = 1 by default; max parsed subdomain intel lines)
    kal_recon_dns_max_domains: int = 1
    kal_recon_dns_max_lines: int = 200
    # KAL-005 — tcpdump (allowlist interface names, comma-separated)
    va_tcpdump_allowed_interfaces: str = "eth0,lo"
    va_tcpdump_interface: str = "eth0"
    va_tcpdump_max_packets: int = 200
    va_tcpdump_timeout_sec: float = 45.0
    va_mitmdump_listen_port: int = 8899
    va_mitmdump_timeout_sec: float = 25.0
    va_capture_max_upload_bytes: int = 5_000_000
    recon_artifact_bucket: str = "argus-recon"
    recon_default_dns_resolver: str = "8.8.8.8"
    recon_scope_strict: bool = True
    recon_rate_limit_per_second: int = 10
    # RECON-001 — optional override for pipeline throttling (when unset, use recon_rate_limit_per_second).
    recon_rate_limit: int | None = None
    recon_max_subdomains: int = 10000
    # RECON-002 — optional cap for passive subdomain CLI bundle (falls back to RECON_TOOLS_TIMEOUT if unset)
    recon_passive_subdomain_timeout_sec: int | None = None
    # RECON-002 — theHarvester -b sources (comma-separated, subset of policy allowlist)
    recon_theharvester_sources: str = "crtsh,anubis,urlscan"
    recon_theharvester_recon_limit: int = 300
    recon_theharvester_passive_enabled: bool = True
    # RECON-001 — pipeline mode (passive / active / full). Default full preserves legacy behavior.
    recon_mode: Literal["passive", "active", "full"] = "full"
    # When true, forces passive mode regardless of recon_mode.
    recon_passive_only: bool = False
    recon_active_depth: int = 1
    # Recon extras default ON ("run everything"): a declared scope confines targets,
    # but which recon STEPS run is no longer reduced by config. Operators can still
    # turn an individual extra off via its env var.
    recon_enable_content_discovery: bool = True
    recon_deep_port_scan: bool = True
    # RECON-005 — optional naabu + nmap -sV deep scan (full mode + RECON_DEEP_PORT_SCAN only)
    recon_deep_naabu_enabled: bool = True
    recon_deep_naabu_top_ports: int = 500
    recon_deep_max_hosts: int = 5
    recon_deep_max_ports_per_host: int = 40
    recon_deep_timeout_sec: int | None = None
    # REAL-VAL-07 / F7-E2b — bounded per-subdomain web-layer probe (security headers)
    # on the deep/full profile, so discovered subdomains are actually web-tested, not
    # only port-scanned. Cheap, sandbox-free; capped to keep deep-scan cost bounded.
    recon_subdomain_header_max_hosts: int = 3
    recon_js_analysis: bool = True
    # RECON-007 — JS / query-param harvest (caps + optional linkfinder / unfurl CLI)
    recon_js_max_merged_urls: int = 20000
    recon_js_max_js_urls: int = 200
    recon_js_max_downloads: int = 15
    recon_js_max_response_bytes: int = 1_048_576
    recon_js_linkfinder_enabled: bool = True
    recon_js_unfurl_enabled: bool = False
    recon_js_unfurl_max_urls: int = 10
    recon_screenshots: bool = True
    # RECON-008 — asnmap (apex) + gowitness caps (full mode + flags; passive has no optional steps)
    recon_asnmap_enabled: bool = True
    # asnmap requires a ProjectDiscovery Cloud (PDCP) API key; without it the tool
    # prompts on /dev/tty and aborts in the non-interactive sandbox. Empty → skip asnmap.
    # Reads the same PDCP_API_KEY that the sandbox container exposes to asnmap, so a
    # single env var both opens the gate (here) and authenticates the tool (sandbox).
    recon_pdcp_api_key: str = Field(
        default="",
        validation_alias=AliasChoices(
            "RECON_PDCP_API_KEY",
            "PDCP_API_KEY",
            "recon_pdcp_api_key",
        ),
    )
    recon_gowitness_max_urls: int = 25
    recon_gowitness_timeout_sec: int | None = None
    recon_gowitness_concurrency: int = 3
    recon_tool_selection: str = ""
    recon_wordlist_path: str = ""
    # RECON-003 — dnsx multi-type probe, optional dig ANY, MinIO dns_records + raw; heuristic takeover hints
    recon_dns_depth_enabled: bool = True
    recon_dns_depth_dig_deep: bool = False
    recon_dns_depth_takeover_hints: bool = True
    recon_dnsx_record_types: str = "a,aaaa,cname,mx,txt,ns"
    recon_dnsx_include_resp: bool = False
    recon_dnsx_silent: bool = False
    recon_dns_depth_timeout_sec: int | None = None
    recon_dnsx_extra_flags: str = ""
    # RECON-004 — httpx / whatweb / nuclei tech recon (nuclei: -tags or comma -t list from env)
    recon_nuclei_tech_tags: str = "tech"
    recon_nuclei_tech_templates: str = ""

    # ENH-V2 — Feature flags for new enrichment modules
    shodan_enrichment_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("SHODAN_ENRICHMENT_ENABLED", "shodan_enrichment_enabled"),
    )
    # Dark Web Monitoring global kill-switch. OFF by default — one of three gates
    # (also: per-scan opt-in + per-tenant entitlement). No DWM egress without all three.
    dark_web_monitoring_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_DARK_WEB_MONITORING_ENABLED", "dark_web_monitoring_enabled"
        ),
    )
    # Free, keyless DWM sources (§6). Each runs ONLY inside an already triple-gated
    # sweep; these flags let an operator disable that source's network egress without
    # turning off DWM entirely. Default on — they are free CT-log / Shodan-InternetDB
    # queries that feed subdomain + exposed-service observations.
    dwm_ct_logs_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("DWM_CT_LOGS_ENABLED", "dwm_ct_logs_enabled"),
    )
    dwm_shodan_internetdb_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "DWM_SHODAN_INTERNETDB_ENABLED", "dwm_shodan_internetdb_enabled"
        ),
    )
    # Scheduled DWM re-sweep (§6). OFF by default — when on, a beat task re-enqueues a
    # sweep for each recently-monitored (tenant, target) so exposures are tracked over
    # time. Every re-enqueued sweep still re-checks all three authoritative gates.
    dwm_scheduled_resweep_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "DWM_SCHEDULED_RESWEEP_ENABLED", "dwm_scheduled_resweep_enabled"
        ),
    )
    dwm_resweep_lookback_days: int = Field(
        default=7,
        validation_alias=AliasChoices("DWM_RESWEEP_LOOKBACK_DAYS", "dwm_resweep_lookback_days"),
    )
    dwm_resweep_max_targets: int = Field(
        default=50,
        validation_alias=AliasChoices("DWM_RESWEEP_MAX_TARGETS", "dwm_resweep_max_targets"),
    )
    dwm_resweep_interval_hours: int = Field(
        default=24,
        validation_alias=AliasChoices("DWM_RESWEEP_INTERVAL_HOURS", "dwm_resweep_interval_hours"),
    )
    perplexity_intel_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("PERPLEXITY_INTEL_ENABLED", "perplexity_intel_enabled"),
    )
    adversarial_score_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("ADVERSARIAL_SCORE_ENABLED", "adversarial_score_enabled"),
    )
    exploitability_validation_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "EXPLOITABILITY_VALIDATION_ENABLED", "exploitability_validation_enabled"
        ),
    )
    poc_generation_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("POC_GENERATION_ENABLED", "poc_generation_enabled"),
    )

    #: Scan mode: quick | standard | deep | lab. Controls category scope and reasoning effort.
    scan_mode: str = Field(
        default="standard",
        validation_alias=AliasChoices("SCAN_MODE", "scan_mode"),
    )
    #: LLM dedup during enrichment pipeline.
    llm_dedup_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("LLM_DEDUP_ENABLED", "llm_dedup_enabled"),
    )
    #: Memory compression for long scans (>40 LLM calls).
    memory_compression_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("MEMORY_COMPRESSION_ENABLED", "memory_compression_enabled"),
    )

    # Governance / Safety — observing-only monitor (F-M01). Default True.
    # When enabled, call_llm_unified() runs SafetyMonitor pre-/post-check on every LLM call.
    # SafetyMonitor never blocks: alerts are logged at WARNING level only.
    safety_monitor_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("SAFETY_MONITOR_ENABLED", "safety_monitor_enabled"),
    )

    @field_validator("safety_monitor_enabled", mode="before")
    @classmethod
    def coerce_safety_monitor_enabled(cls, v: object) -> bool:
        if v is None or v == "":
            return True
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"true", "1", "yes", "on"}
        return bool(v)

    @field_validator("argus_unified_llm_gateway", mode="before")
    @classmethod
    def coerce_argus_unified_llm_gateway(cls, v: object) -> bool:
        if v is None or v == "":
            return True
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"true", "1", "yes", "on"}
        return bool(v)

    @field_validator("quick_mode_enabled", "quick_cloud_llm_allowed", mode="before")
    @classmethod
    def coerce_quick_mode_enabled(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"true", "1", "yes", "on"}
        return bool(v)

    @field_validator(
        "recon_rate_limit",
        "recon_passive_subdomain_timeout_sec",
        "recon_deep_timeout_sec",
        "recon_dns_depth_timeout_sec",
        "recon_gowitness_timeout_sec",
        "quick_compact_wall_clock_seconds",
        "quick_balanced_wall_clock_seconds",
        "quick_extended_wall_clock_seconds",
        "quick_max_wall_clock_seconds",
        mode="before",
    )
    @classmethod
    def empty_str_to_none_int(cls, v: object) -> object:
        if isinstance(v, str) and v.strip() == "":
            return None
        return v

    @field_validator("recon_mode", mode="before")
    @classmethod
    def normalize_recon_mode(cls, v: object) -> str:
        if v is None or (isinstance(v, str) and not str(v).strip()):
            return "full"
        s = str(v).strip().lower()
        if s in ("passive", "active", "full"):
            return s
        return "full"

    @field_validator("recon_active_depth", mode="after")
    @classmethod
    def clamp_recon_active_depth(cls, v: int) -> int:
        return max(0, int(v))

    @field_validator("recon_rate_limit", mode="after")
    @classmethod
    def validate_recon_rate_limit(cls, v: int | None) -> int | None:
        if v is None:
            return None
        return max(1, int(v))

    recon_output_base_dir: str = "./recon_output"
    stage1_artifacts_bucket: str = "stage1-artifacts"
    stage2_artifacts_bucket: str = "stage2-artifacts"
    stage3_artifacts_bucket: str = "stage3-artifacts"
    stage4_artifacts_bucket: str = "stage4-artifacts"
    exploitation_timeout_minutes: int = 10
    exploitation_max_concurrent: int = 3
    exploitation_approval_timeout_minutes: int = 60
    # Per-execution finding cap. Production/quick stay at the hard-coded 10 (cost/time
    # control). A VERIFIED lab_unrestricted lease raises it to this value for deep
    # authorized runs. Env: EXPLOITATION_LAB_MAX_FINDINGS_PER_RUN.
    exploitation_lab_max_findings_per_run: int = 200

    # WEB-006 — destructive tools requiring explicit per-scan approval
    destructive_tool_names: str = "sqlmap,commix"
    # Lab / staging: server-side hint only. Does **not** bypass per-tool scan flags; see ``argus_lab_mode``.
    va_lab_profile_allow_destructive_tools: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "VA_LAB_PROFILE_ALLOW_DESTRUCTIVE_TOOLS",
            "va_lab_profile_allow_destructive_tools",
        ),
    )
    #: Opt-in: allow destructive VA tools only when True AND per-scan ``scan_approval_flags`` grants
    #: the tool. Safe default False (never treat production as a lab). Env: ``ARGUS_LAB_MODE``.
    argus_lab_mode: bool = Field(
        default=False,
        validation_alias=AliasChoices("ARGUS_LAB_MODE", "argus_lab_mode"),
    )
    #: When True (default), destructive runs expect explicit signed/recorded approval workflow in
    #: addition to per-scan flags (flags remain mandatory; ``None`` never enables destructive).
    #: Env: ``ARGUS_REQUIRE_SIGNED_SCAN_APPROVAL``.
    argus_scan_approval_required: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_REQUIRE_SIGNED_SCAN_APPROVAL",
            "argus_require_signed_scan_approval",
        ),
    )

    # --- P2-002 — Active injection env modes (FE contracts unchanged; lab fail-closed) ---
    #
    # quick: minimal tool set / shallow probes (planner uses mode when implemented).
    # standard: default balanced coverage.
    # deep / maximum: extended families + higher caps (still non-destructive unless lab chain passes).
    # lab: requires full lab_destructive_execution_allowed chain for destructive tooling.
    #
    # Lab / destructive: ARGUS_LAB_MODE + ARGUS_DESTRUCTIVE_LAB_MODE + sandbox + signed ids +
    # allowed targets. ARGUS_KILL_SWITCH_REQUIRED=true means runtime kill-switch must clear
    # before execution; the settings-only lab_destructive_execution_allowed() returns False
    # when kill-switch is required (cannot verify Redis here).
    argus_active_injection_mode: str = Field(
        default="standard",
        validation_alias=AliasChoices(
            "ARGUS_ACTIVE_INJECTION_MODE",
            "argus_active_injection_mode",
        ),
    )
    #: Separate from ARGUS_LAB_MODE: explicit opt-in for destructive lab execution preflight.
    argus_destructive_lab_mode: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_DESTRUCTIVE_LAB_MODE",
            "argus_destructive_lab_mode",
        ),
    )
    #: Comma-separated allowlist (env is not JSON; use CSV, not a JSON array).
    argus_lab_allowed_targets: str = Field(
        default="",
        validation_alias=AliasChoices(
            "ARGUS_LAB_ALLOWED_TARGETS",
            "argus_lab_allowed_targets",
        ),
    )
    argus_lab_operator_id: str = Field(
        default="",
        validation_alias=AliasChoices(
            "ARGUS_LAB_OPERATOR_ID",
            "argus_lab_operator_id",
        ),
    )
    argus_lab_signed_approval_id: str = Field(
        default="",
        validation_alias=AliasChoices(
            "ARGUS_LAB_SIGNED_APPROVAL_ID",
            "argus_lab_signed_approval_id",
        ),
    )
    #: Non-empty enables downstream AI candidate ingestion path (path or marker; planner TBD).
    argus_ai_payload_candidates: str = Field(
        default="",
        validation_alias=AliasChoices(
            "ARGUS_AI_PAYLOAD_CANDIDATES",
            "argus_ai_payload_candidates",
        ),
    )
    argus_ai_generated_lab_payloads: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "ARGUS_AI_GENERATED_LAB_PAYLOADS",
            "argus_ai_generated_lab_payloads",
        ),
    )
    argus_oast_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("ARGUS_OAST_ENABLED", "argus_oast_enabled"),
    )
    argus_kill_switch_required: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "ARGUS_KILL_SWITCH_REQUIRED",
            "argus_kill_switch_required",
        ),
    )
    argus_active_injection_rate_limit_per_sec: float = Field(
        default=10.0,
        ge=0.0,
        validation_alias=AliasChoices(
            "ARGUS_ACTIVE_INJECTION_RATE_LIMIT_PER_SEC",
            "argus_active_injection_rate_limit_per_sec",
        ),
    )
    argus_active_injection_timeout_sec: float = Field(
        default=120.0,
        ge=1.0,
        validation_alias=AliasChoices(
            "ARGUS_ACTIVE_INJECTION_TIMEOUT_SEC",
            "argus_active_injection_timeout_sec",
        ),
    )
    argus_active_injection_max_concurrency: int = Field(
        default=3,
        ge=1,
        validation_alias=AliasChoices(
            "ARGUS_ACTIVE_INJECTION_MAX_CONCURRENCY",
            "argus_active_injection_max_concurrency",
        ),
    )

    @field_validator("argus_active_injection_mode", mode="before")
    @classmethod
    def normalize_argus_active_injection_mode(cls, v: object) -> str:
        allowed = frozenset({"quick", "standard", "deep", "maximum", "lab"})
        if v is None or (isinstance(v, str) and not str(v).strip()):
            return "standard"
        s = str(v).strip().lower()
        return s if s in allowed else "standard"

    @field_validator("argus_lab_allowed_targets", mode="after")
    @classmethod
    def strip_argus_lab_allowed_targets(cls, v: str) -> str:
        return (v or "").strip()

    @field_validator("argus_destructive_lab_mode", mode="before")
    @classmethod
    def coerce_argus_destructive_lab_mode(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"true", "1", "yes", "on"}
        return bool(v)

    @field_validator(
        "argus_ai_generated_lab_payloads",
        "argus_oast_enabled",
        mode="before",
    )
    @classmethod
    def coerce_active_injection_lab_flags(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            s = v.strip().lower()
            if s in {"false", "0", "no", "off"}:
                return False
            return s in {"true", "1", "yes", "on"}
        return bool(v)

    @field_validator("argus_kill_switch_required", mode="before")
    @classmethod
    def coerce_argus_kill_switch_required(cls, v: object) -> bool:
        """Default true; explicit false/0/off disables the preflight gate."""
        if v is None or v == "":
            return True
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            s = v.strip().lower()
            if s in {"false", "0", "no", "off"}:
                return False
            return s in {"true", "1", "yes", "on"}
        return bool(v)

    @field_validator("argus_active_injection_rate_limit_per_sec", mode="before")
    @classmethod
    def coerce_rate_limit_per_sec(cls, v: object) -> float:
        if v is None or (isinstance(v, str) and not str(v).strip()):
            return 10.0
        return float(v)

    @field_validator("argus_active_injection_timeout_sec", mode="before")
    @classmethod
    def coerce_active_injection_timeout(cls, v: object) -> float:
        if v is None or (isinstance(v, str) and not str(v).strip()):
            return 120.0
        return float(v)

    @field_validator("argus_active_injection_max_concurrency", mode="before")
    @classmethod
    def coerce_active_injection_max_concurrency(cls, v: object) -> int:
        if v is None or (isinstance(v, str) and not str(v).strip()):
            return 3
        return int(v)

    @field_validator("argus_lab_operator_id", "argus_lab_signed_approval_id", mode="after")
    @classmethod
    def strip_lab_ids(cls, v: str) -> str:
        return (v or "").strip()

    @field_validator("argus_ai_payload_candidates", mode="after")
    @classmethod
    def strip_ai_payload_candidates(cls, v: str) -> str:
        return (v or "").strip()

    @field_validator("argus_lab_mode", mode="before")
    @classmethod
    def coerce_argus_lab_mode(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"true", "1", "yes", "on"}
        return bool(v)

    @field_validator("argus_scan_approval_required", mode="before")
    @classmethod
    def coerce_argus_scan_approval_required(cls, v: object) -> bool:
        if v is None or v == "":
            return True
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            s = v.strip().lower()
            if s in {"false", "0", "no", "off"}:
                return False
            return s in {"true", "1", "yes", "on"}
        return bool(v)

    # KAL-002 — MCP password-audit tools (hydra/medusa): server-side gate in addition to request opt-in.
    # Env: KAL_ALLOW_PASSWORD_AUDIT=true
    kal_allow_password_audit: bool = False

    # KAL-006 — searchsploit from recon service/version strings (bounded queries).
    # Env: SEARCHSPLOIT_ENABLED, SEARCHSPLOIT_MAX_QUERIES
    searchsploit_enabled: bool = True
    searchsploit_max_queries: int = 8

    # KAL-006 — optional Trivy filesystem scan when recon collected requirements.txt / package.json.
    # Env: TRIVY_ENABLED
    trivy_enabled: bool = False

    # VDF-005 — theHarvester in VA sandbox (emails → masked Valhalla context). Env: HARVESTER_ENABLED
    harvester_enabled: bool = False

    # VDF-008 — optional gospider/parsero after robots/sitemap fetch. Env: VA_ROBOTS_EXTENDED_PIPELINE
    va_robots_extended_pipeline: bool = False

    # ------------------------------------------------------------------
    # Top-10 security integration (S1-S8). Gated capability flags.
    # Default ON per owner decision (2026-11-28); rollout is still
    # validated by the S9 verified_finding_precision eval gate.
    # ------------------------------------------------------------------
    # S1 — Trivy supply-chain layer: full --scanners vuln,secret,misconfig,license
    # + CycloneDX SBOM artifact + per-class evidence-tier mapping. Env: SCANNER_TRIVY_ENABLED
    scanner_trivy_enabled: bool = True
    # S3 — coverage ledger (asset test coverage) + disprove-verifier (local-only LLM
    # refutation pass before CONFIRMED) + cloudflare pre-flight validators.
    # Env: AUDIT_COVERAGE_LEDGER_ENABLED
    audit_coverage_ledger_enabled: bool = True
    # S5 — dual-stream (SAST trivy + DAST) finding reconciliation into the exploitation
    # queue (dual-stream priority boost + no-exploit-no-report). Env: RECONCILIATION_ENABLED
    reconciliation_enabled: bool = True
    # §A3/§A7 — LIVE wiring of reconcile() into the exploitation dispatch
    # (enrich_exploitation_queue). DEFAULT ON (operator decision 2026-11-30): N-way
    # scanner agreement enriches the exploitation queue by default. The legacy
    # single-stream path stays reachable by setting this false; the enrichment is
    # fail-soft (errors fall back to the legacy queue without aborting the phase).
    # Env: RECONCILIATION_EXPLOITATION_WIRING_ENABLED
    reconciliation_exploitation_wiring_enabled: bool = True
    # S4 — Claude-BugHunter knowledge (vuln-class playbooks + 7-Question Gate) in the
    # prompt-registry / RAG + pre-submit gate over the arbiter. Env: KNOWLEDGE_BUGHUNTER_ENABLED
    knowledge_bughunter_enabled: bool = True
    # S6a — sherlock username OSINT -> recon + DWM (evidence_tier cap SUSPECTED, not in
    # Midgard). Env: OSINT_SHERLOCK_ENABLED
    osint_sherlock_enabled: bool = True
    # S6b — Caido HTTP-intercept proxy as a DAST tool (req/resp evidence binding).
    # Env: DAST_CAIDO_PROXY_ENABLED
    dast_caido_proxy_enabled: bool = True
    # S6c — OpenAPI/Swagger/Postman ingest -> recon endpoint map. Env: RECON_OPENAPI_INGEST_ENABLED
    recon_openapi_ingest_enabled: bool = True
    # S6d — codex-security SAST line; LLM strictly on the local gateway (WRB-001).
    # Env: SAST_CODEX_ENABLED
    sast_codex_enabled: bool = True
    # S7 — retester (re-run a finding, record reproduced|not_reproduced|changed).
    # Env: RETESTER_ENABLED
    retester_enabled: bool = True
    # S7 — noise governor over token/turn budgets: pause/escalate on rate/volume
    # thresholds for autonomous activity. Env: NOISE_GOVERNOR_ENABLED
    noise_governor_enabled: bool = True
    # S8 — optional shirudo eBPF runtime hardening of the sandbox / detonation zone.
    # Env: HARDENING_SHIRUDO_ENABLED
    hardening_shirudo_enabled: bool = True
    # S8 — optional sniffnet/pcap detonation traffic capture (separate process).
    # Env: OBS_SNIFFNET_ENABLED
    obs_sniffnet_enabled: bool = True

    # KAL-006 — Pwned Passwords k-anonymity API during reporting only; requires explicit opt-in.
    # Never log plaintext passwords. Env: HIBP_PASSWORD_CHECK_OPT_IN
    hibp_password_check_opt_in: bool = True

    # KAL-003 — Multi-phase nmap recon (sandbox + KAL network_scanning policy).
    nmap_recon_cycle: bool = True  # env NMAP_RECON_CYCLE
    nmap_full_tcp: bool = False  # env NMAP_FULL_TCP
    nmap_udp_top50: bool = False  # env NMAP_UDP_TOP50
    nmap_recon_phase_timeout_sec: int = 600  # env NMAP_RECON_PHASE_TIMEOUT_SEC

    # RPT-004 — language for AI-generated report sections. English-only.
    report_language: str = Field(
        default="en",
        validation_alias=AliasChoices("REPORT_LANGUAGE", "report_language"),
    )

    # RPT-004 — AI report section text cache (Redis)
    ai_text_cache_ttl_seconds: int = 604800
    # T9 — replace executive AI text with grounded fallback when prose disagrees with structured counts/HIBP.
    # Env: AI_TEXT_EXECUTIVE_FACT_CHECK_REPLACE (default true)
    ai_text_executive_fact_check_replace: bool = True

    # OWASP-001 — Russian OWASP Top 10:2025 reference JSON for reports/templates. Env: OWASP_JSON_PATH
    # Relative paths resolve from backend package root (directory containing ``src/``).
    owasp_json_path: str = "data/owasp_top_10_2025_ru.json"

    # ---------------------------------------------------------------------
    # Backend MCP server (Backlog/dev1_md §13 — src.mcp.server).
    # All MCP_* knobs are optional; sensible defaults keep stdio mode usable
    # out of the box. Production HTTP/SSE deployments MUST set MCP_AUTH_TOKEN
    # (or expose JWT / API-key headers via an auth proxy).
    # ---------------------------------------------------------------------
    mcp_transport: Literal["stdio", "streamable-http", "sse"] = Field(
        default="stdio",
        validation_alias=AliasChoices("MCP_TRANSPORT", "mcp_transport"),
    )
    mcp_http_host: str = Field(
        default="127.0.0.1",
        validation_alias=AliasChoices("MCP_HTTP_HOST", "mcp_http_host"),
    )
    mcp_http_port: int = Field(
        default=8765,
        validation_alias=AliasChoices("MCP_HTTP_PORT", "mcp_http_port"),
    )
    mcp_server_name: str = Field(
        default="argus",
        validation_alias=AliasChoices("MCP_SERVER_NAME", "mcp_server_name"),
    )
    mcp_log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO",
        validation_alias=AliasChoices("MCP_LOG_LEVEL", "mcp_log_level"),
    )
    mcp_auth_token: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MCP_AUTH_TOKEN", "mcp_auth_token"),
    )
    mcp_stdio_tenant_id: str = Field(
        default="00000000-0000-0000-0000-000000000001",
        validation_alias=AliasChoices("MCP_STDIO_TENANT_ID", "mcp_stdio_tenant_id"),
    )
    mcp_stdio_actor_id: str = Field(
        default="local-stdio",
        validation_alias=AliasChoices("MCP_STDIO_ACTOR_ID", "mcp_stdio_actor_id"),
    )
    mcp_config_path: str = Field(
        default="backend/config/mcp/server.yaml",
        validation_alias=AliasChoices("MCP_CONFIG_PATH", "mcp_config_path"),
    )
    mcp_config_signatures_path: str = Field(
        default="backend/config/mcp/SIGNATURES",
        validation_alias=AliasChoices("MCP_CONFIG_SIGNATURES_PATH", "mcp_config_signatures_path"),
    )
    mcp_config_keys_dir: str = Field(
        default="backend/config/mcp/_keys",
        validation_alias=AliasChoices("MCP_CONFIG_KEYS_DIR", "mcp_config_keys_dir"),
    )

    # Web Workbench: directory of Ed25519 *public* keys that endorse signed
    # Engagement Authorization Profiles (EAP). Fail-closed: if the directory is
    # missing or empty, no EAP verifies and every attach is rejected as invalid.
    wb_eap_keys_dir: str = Field(
        default="backend/config/engagement/_keys",
        validation_alias=AliasChoices("WB_EAP_KEYS_DIR", "wb_eap_keys_dir"),
    )

    # Web Workbench: urlsafe-base64 Fernet key (KEK) used to seal proxy MITM CA
    # private keys at rest. MUST come from env / secret manager — never a literal
    # in code or server.yaml. Fail-closed: unset ⇒ CA issuance is unavailable
    # (503) and no CA private key is ever persisted in plaintext.
    wb_ca_sealing_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("WB_CA_SEALING_KEY", "wb_ca_sealing_key"),
    )

    # ARG-035 — MCP webhook notifications + per-LLM-client rate limiter.
    # All three webhook URLs / API tokens MUST come from env (server.yaml never
    # carries secrets). The master kill-switch is MCP_NOTIFICATIONS_ENABLED;
    # individual adapters live behind their own per-tenant flag in server.yaml.
    mcp_notifications_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("MCP_NOTIFICATIONS_ENABLED", "mcp_notifications_enabled"),
    )
    slack_webhook_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("SLACK_WEBHOOK_URL", "slack_webhook_url"),
    )
    # ARG-048 — Slack interactive-action callback signing secret. The
    # ``Slack-App → Basic Information → Signing Secret`` value MUST be
    # provided when the callback router is mounted; absence forces the
    # router into hard-fail mode (HTTP 503 on every request) so a
    # mis-configured deployment cannot silently accept unsigned actions.
    slack_signing_secret: str | None = Field(
        default=None,
        validation_alias=AliasChoices("SLACK_SIGNING_SECRET", "slack_signing_secret"),
    )
    linear_api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("LINEAR_API_KEY", "linear_api_key"),
    )
    linear_team_map: str | None = Field(
        default=None,
        validation_alias=AliasChoices("LINEAR_TEAM_MAP", "linear_team_map"),
    )
    jira_site_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("JIRA_SITE_URL", "jira_site_url"),
    )
    jira_user_email: str | None = Field(
        default=None,
        validation_alias=AliasChoices("JIRA_USER_EMAIL", "jira_user_email"),
    )
    jira_api_token: str | None = Field(
        default=None,
        validation_alias=AliasChoices("JIRA_API_TOKEN", "jira_api_token"),
    )
    jira_project_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("JIRA_PROJECT_KEY", "jira_project_key"),
    )
    jira_finding_field_id: str | None = Field(
        default=None,
        validation_alias=AliasChoices("JIRA_FINDING_FIELD_ID", "jira_finding_field_id"),
    )

    @field_validator(
        "mcp_notifications_enabled",
        mode="before",
    )
    @classmethod
    def coerce_mcp_notifications_enabled(cls, v: object) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"true", "1", "yes", "on"}
        return bool(v)

    @field_validator("mcp_http_port", mode="after")
    @classmethod
    def validate_mcp_http_port(cls, v: int) -> int:
        if not (1 <= v <= 65_535):
            raise ValueError(f"MCP_HTTP_PORT must be in 1..65535, got {v}")
        return v

    @model_validator(mode="after")
    def _enforce_production_admin_auth(self) -> Self:
        """B6-T09 / ISS-T20-003 — fail-fast on unsafe admin auth in production.

        Triggered ONLY when ``ENVIRONMENT=production`` (case-insensitive).
        Two invariants:

        * ``ADMIN_AUTH_MODE`` MUST be ``session``. The ``cookie`` and
          ``both`` modes fall back to the legacy ``X-Admin-Key`` shim, which
          relies on client-writable cookies for role/tenant — safe only in
          dev where the operator is already trusted. Letting it ride into
          production would let any visitor mint themselves an admin role.

        * ``ADMIN_SESSION_PEPPER`` MUST be non-empty when sessions are
          enabled. The pepper is the HMAC key used to hash session ids at
          rest (Alembic 030); without it the resolver hard-fails with
          HTTP 503 and admin access is bricked.

        On violation we log CRITICAL with structured fields and call
        ``SystemExit(1)`` so the process aborts at boot — long before any
        request ever lands. Both failure paths are silent in dev / staging
        / tests because they only fire when ``ENVIRONMENT=production``.
        """
        env = self.environment.strip().lower()
        if env != "production":
            return self

        logger = logging.getLogger("src.core.config")

        if self.admin_auth_mode != "session":
            logger.critical(
                "admin_auth_mode_unsafe_for_production",
                extra={
                    "event": "argus.config.admin_auth_mode_unsafe_for_production",
                    "admin_auth_mode": self.admin_auth_mode,
                    "environment": env,
                    "remediation": (
                        "Set ADMIN_AUTH_MODE=session in production. "
                        "The cookie/both modes are dev-only shims "
                        "(B6-T09 / ISS-T20-003)."
                    ),
                },
            )
            raise SystemExit(1)

        if self.admin_auth_mode in ("session", "both") and not self.admin_session_pepper.strip():
            logger.critical(
                "admin_session_pepper_missing_in_production",
                extra={
                    "event": "argus.config.admin_session_pepper_missing",
                    "admin_auth_mode": self.admin_auth_mode,
                    "environment": env,
                    "remediation": (
                        "Generate ADMIN_SESSION_PEPPER with: "
                        'python -c "import secrets; '
                        'print(secrets.token_urlsafe(48))" '
                        "(B6-T09 / ISS-T20-003)."
                    ),
                },
            )
            raise SystemExit(1)

        return self

    @property
    def celery_broker(self) -> str:
        return self.celery_broker_url or self.redis_url

    @property
    def destructive_tools(self) -> frozenset[str]:
        """Parse DESTRUCTIVE_TOOL_NAMES into a deduplicated frozenset of canonical names."""
        return frozenset(
            t.strip().lower() for t in self.destructive_tool_names.split(",") if t.strip()
        )

    @property
    def destructive_lab_mode(self) -> bool:
        """Opt-in lab flag for high-risk active tools (sqlmap, commix, …). Alias of :attr:`argus_lab_mode` (``ARGUS_LAB_MODE``)."""
        return bool(self.argus_lab_mode)

    def get_cors_origins_list(self) -> list[str]:
        """Merge VERCEL_FRONTEND_URL, CORS_ORIGINS, and localhost dev origins (deduped)."""
        dev_defaults = [
            "http://localhost:5000",
            "http://127.0.0.1:5000",
            "http://localhost:6100",
            "http://127.0.0.1:6100",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5800",
            "http://127.0.0.1:5800",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
            "http://localhost:3001",
            "http://127.0.0.1:3001",
        ]
        seen: set[str] = set()
        out: list[str] = []

        def add(origin: str) -> None:
            o = origin.strip().rstrip("/")
            if o and o not in seen:
                seen.add(o)
                out.append(o)

        vf = (self.vercel_frontend_url or "").strip()
        if vf:
            add(vf)

        raw = (self.cors_origins or "").strip()
        if raw and raw != "*":
            for part in raw.split(","):
                add(part)

        include_dev = self.debug or os.getenv("CORS_INCLUDE_DEV_ORIGINS", "true").lower() == "true"
        if not out:
            return list(dev_defaults) if include_dev else []

        if include_dev:
            for d in dev_defaults:
                add(d)
        return out


def lab_destructive_execution_allowed(
    settings: Settings,
    extra_allowed_targets: list[str] | None = None,
) -> bool:
    """Return True only when destructive lab execution is fully pre-authorized (conservative).

    Requires lab mode, explicit destructive lab flag, non-empty operator + signed approval ids,
    sandbox, and at least one allowed target. ``extra_allowed_targets`` lets a per-scan
    allowlist satisfy the "at least one allowed target" requirement when the global
    ``argus_lab_allowed_targets`` is empty — every other gate still applies, so this only
    scopes *which* targets are in play, never *whether* destructive mode is enabled. When
    :attr:`Settings.argus_kill_switch_required` is True, this settings-only check cannot verify
    Redis kill-switch clearance and returns False — the runner must consult
    :mod:`src.policy.kill_switch` and gate there.
    """
    if not settings.argus_lab_mode:
        return False
    if not settings.argus_destructive_lab_mode:
        return False
    if not settings.sandbox_enabled:
        return False
    if not (settings.argus_lab_operator_id or "").strip():
        return False
    if not (settings.argus_lab_signed_approval_id or "").strip():
        return False
    global_targets = [
        p.strip() for p in (settings.argus_lab_allowed_targets or "").split(",") if p.strip()
    ]
    extra_targets = [str(t).strip() for t in (extra_allowed_targets or []) if str(t).strip()]
    if not global_targets and not extra_targets:
        return False
    # kill-switch clearance can't be verified from settings alone; the runner
    # gates on Redis separately, so this settings-only check stays conservative.
    return not settings.argus_kill_switch_required


settings = Settings()


def _sync_llm_api_keys_to_environ() -> None:
    """Copy LLM keys from Pydantic-loaded ``backend/.env`` into ``os.environ``.

    Pydantic Settings reads ``.env`` into ``settings`` fields but does not populate
    ``os.environ``. Code in ``src.llm.adapters`` and ``src.core.llm_config`` only
    reads ``os.environ``. Values already set in the real environment win.
    """
    # ENVIRONMENT and ADMIN_* are also read by os.getenv() in validators and middleware.
    if (os.environ.get("ENVIRONMENT") or "").strip() == "":
        env_val = os.getenv("ENVIRONMENT", settings.model_config.get("env_file", ""))  # noqa
        os.environ.setdefault("ENVIRONMENT", "development")

    pairs: list[tuple[str, str | None]] = [
        ("OPENAI_API_KEY", settings.openai_api_key),
        ("DEEPSEEK_API_KEY", settings.deepseek_api_key),
        ("OPENROUTER_API_KEY", settings.openrouter_api_key),
        ("NVIDIA_API_KEY", settings.nvidia_api_key),
        ("GOOGLE_API_KEY", settings.google_api_key),
        ("KIMI_API_KEY", settings.kimi_api_key),
        ("PERPLEXITY_API_KEY", settings.perplexity_api_key),
        ("ADMIN_AUTH_MODE", settings.admin_auth_mode),
    ]
    for env_key, val in pairs:
        if not val or not str(val).strip():
            continue
        if (os.environ.get(env_key) or "").strip():
            continue
        os.environ[env_key] = str(val).strip()

    if settings.llm_primary_provider:
        os.environ.setdefault("LLM_PRIMARY_PROVIDER", settings.llm_primary_provider)

    flag_pairs = [
        ("SHODAN_ENRICHMENT_ENABLED", str(settings.shodan_enrichment_enabled).lower()),
        ("PERPLEXITY_INTEL_ENABLED", str(settings.perplexity_intel_enabled).lower()),
        ("ADVERSARIAL_SCORE_ENABLED", str(settings.adversarial_score_enabled).lower()),
        (
            "EXPLOITABILITY_VALIDATION_ENABLED",
            str(settings.exploitability_validation_enabled).lower(),
        ),
        ("POC_GENERATION_ENABLED", str(settings.poc_generation_enabled).lower()),
        ("SCAN_MODE", settings.scan_mode),
        ("LLM_DEDUP_ENABLED", str(settings.llm_dedup_enabled).lower()),
        (
            "MEMORY_COMPRESSION_ENABLED",
            str(settings.memory_compression_enabled).lower(),
        ),
        ("LLM_PRIMARY_PROVIDER", settings.llm_primary_provider),
    ]
    for env_key, val in flag_pairs:
        if val:
            os.environ.setdefault(env_key, val)


_sync_llm_api_keys_to_environ()
