"""Declarative catalog of configurable integrations (admin /admin/system).

One :class:`ResourceSpec` per connectable resource. Drives the admin UI (groups,
fields, which resources offer a live connection test / balance check) and the
backend endpoints. ``fields`` are the environment-variable names the runtime
reads; the resolver patches ``os.environ`` so a saved value is used with no
restart. ``test``/``balance`` reference a probe in :mod:`src.integrations.probes`
(``None`` = no live probe available for that resource).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CredentialField:
    env_name: str
    label: str
    secret: bool = True  # render as a write-only password input + ***last4


@dataclass(frozen=True)
class ResourceSpec:
    id: str
    title: str
    group: str
    fields: tuple[CredentialField, ...]
    test: str | None = None     # probe id for live connection test
    balance: str | None = None  # probe id for account balance / limit
    note: str = ""
    docs_url: str = ""


def _k(env: str, label: str, secret: bool = True) -> CredentialField:
    return CredentialField(env_name=env, label=label, secret=secret)


# --------------------------------------------------------------------------- #
GROUP_CLOUD_LLM = "Cloud LLM"
GROUP_LOCAL_MODELS = "Local models"
GROUP_OSINT = "OSINT / Threat-intel"
GROUP_NOTIFY = "Notifications / Ticketing"
GROUP_BOUNTY = "Bounty platforms"
GROUP_INFRA = "Infrastructure"
GROUP_OAST = "OAST / callback"

CATALOG: tuple[ResourceSpec, ...] = (
    # ----- Cloud LLM ----------------------------------------------------------
    ResourceSpec("openai", "OpenAI", GROUP_CLOUD_LLM, (_k("OPENAI_API_KEY", "API key"),),
                 test="openai_compatible", balance=None,
                 note="Balance not exposed to API keys (dashboard only)."),
    ResourceSpec("deepseek", "DeepSeek", GROUP_CLOUD_LLM, (_k("DEEPSEEK_API_KEY", "API key"),),
                 test="openai_compatible", balance="deepseek_balance"),
    ResourceSpec("openrouter", "OpenRouter", GROUP_CLOUD_LLM, (_k("OPENROUTER_API_KEY", "API key"),),
                 test="openrouter_key", balance="openrouter_balance",
                 note="Also fronts Kimi & Gemini model slugs."),
    ResourceSpec("kimi", "Kimi (Moonshot)", GROUP_CLOUD_LLM, (_k("KIMI_API_KEY", "API key"),),
                 test="openai_compatible", balance="kimi_balance"),
    ResourceSpec("google_gemini", "Google Gemini", GROUP_CLOUD_LLM, (_k("GOOGLE_API_KEY", "API key"),),
                 test="gemini", balance=None,
                 note="Billing via Google Cloud only."),
    ResourceSpec("perplexity", "Perplexity", GROUP_CLOUD_LLM, (_k("PERPLEXITY_API_KEY", "API key"),),
                 test="perplexity", balance=None, note="OSINT enrichment; no balance API."),
    ResourceSpec("nvidia", "NVIDIA NIM (hosted)", GROUP_CLOUD_LLM, (_k("NVIDIA_API_KEY", "API key"),),
                 test="openai_compatible", balance=None),
    ResourceSpec("anthropic", "Anthropic", GROUP_CLOUD_LLM, (_k("ANTHROPIC_API_KEY", "API key"),),
                 test="anthropic", balance=None, note="Reached via OpenRouter model slugs today."),
    # ----- Local models (URLs, mostly keyless) --------------------------------
    ResourceSpec("whiterabbitneo", "WhiteRabbitNeo (primary)", GROUP_LOCAL_MODELS,
                 (_k("WHITERABBITNEO_URL", "Base URL", secret=False),
                  _k("WHITERABBITNEO_MODEL", "Model id", secret=False),
                  _k("WHITERABBITNEO_API_KEY", "API key")),
                 test="openai_compatible_url", balance=None),
    ResourceSpec("qwythos", "Qwythos (local)", GROUP_LOCAL_MODELS,
                 (_k("QWYTHOS_URL", "Base URL", secret=False),
                  _k("QWYTHOS_MODEL", "Model id", secret=False)),
                 test="openai_compatible_url", balance=None),
    ResourceSpec("qwen_local", "Qwen (local)", GROUP_LOCAL_MODELS,
                 (_k("QWEN_LOCAL_URL", "Base URL", secret=False),),
                 test="openai_compatible_url", balance=None),
    ResourceSpec("gemma_local", "Gemma (local)", GROUP_LOCAL_MODELS,
                 (_k("GEMMA_LOCAL_URL", "Base URL", secret=False),),
                 test="openai_compatible_url", balance=None),
    ResourceSpec("nvidia_nim_self", "NVIDIA NIM (self-hosted)", GROUP_LOCAL_MODELS,
                 (_k("NVIDIA_NIM_BASE_URL", "Base URL", secret=False),
                  _k("NVIDIA_NIM_API_KEY", "API key")),
                 test="openai_compatible_url", balance=None,
                 note="Own key — never reuses the hosted NVIDIA cloud key."),
    # ----- OSINT / threat-intel -----------------------------------------------
    ResourceSpec("shodan", "Shodan", GROUP_OSINT, (_k("SHODAN_API_KEY", "API key"),),
                 test="shodan", balance="shodan_credits"),
    ResourceSpec("virustotal", "VirusTotal", GROUP_OSINT, (_k("VIRUSTOTAL_API_KEY", "API key"),),
                 test="virustotal", balance="virustotal_quota"),
    ResourceSpec("securitytrails", "SecurityTrails", GROUP_OSINT, (_k("SECURITYTRAILS_API_KEY", "API key"),),
                 test="securitytrails", balance="securitytrails_usage"),
    ResourceSpec("github", "GitHub", GROUP_OSINT, (_k("GITHUB_TOKEN", "Token"),),
                 test="github", balance="github_ratelimit"),
    ResourceSpec("censys", "Censys", GROUP_OSINT,
                 (_k("CENSYS_API_KEY", "API ID"), _k("CENSYS_API_SECRET", "API secret")),
                 test="censys", balance="censys_quota"),
    ResourceSpec("abuseipdb", "AbuseIPDB", GROUP_OSINT, (_k("ABUSEIPDB_API_KEY", "API key"),),
                 test="abuseipdb", balance="abuseipdb_quota"),
    ResourceSpec("greynoise", "GreyNoise", GROUP_OSINT, (_k("GREYNOISE_API_KEY", "API key"),),
                 test="greynoise", balance=None),
    ResourceSpec("otx", "OTX (AlienVault)", GROUP_OSINT, (_k("OTX_API_KEY", "API key"),),
                 test="otx", balance=None),
    ResourceSpec("urlscan", "URLScan.io", GROUP_OSINT, (_k("URLSCAN_API_KEY", "API key"),),
                 test=None, balance=None),
    ResourceSpec("nvd", "NVD (NIST CVE)", GROUP_OSINT, (_k("NVD_API_KEY", "API key"),),
                 test="nvd", balance=None, note="Key only raises rate limit; service is keyless."),
    ResourceSpec("pdcp", "ProjectDiscovery Cloud", GROUP_OSINT, (_k("PDCP_API_KEY", "API key"),),
                 test=None, balance=None, note="Gates asnmap; validated inside the sandbox."),
    ResourceSpec("hibp", "Have I Been Pwned", GROUP_OSINT, (_k("HIBP_API_KEY", "API key"),),
                 test=None, balance=None),
    ResourceSpec("dehashed", "DeHashed", GROUP_OSINT,
                 (_k("DEHASHED_USERNAME", "Username", secret=False), _k("DEHASHED_API_KEY", "API key")),
                 test=None, balance=None, note="Dark Web Monitoring (gated)."),
    ResourceSpec("leakcheck", "LeakCheck", GROUP_OSINT, (_k("LEAKCHECK_API_KEY", "API key"),),
                 test=None, balance=None, note="Dark Web Monitoring (gated)."),
    # ----- Notifications / ticketing ------------------------------------------
    ResourceSpec("slack", "Slack", GROUP_NOTIFY,
                 (_k("SLACK_WEBHOOK_URL", "Webhook URL"), _k("SLACK_SIGNING_SECRET", "Signing secret")),
                 test=None, balance=None),
    ResourceSpec("resend", "Resend (email)", GROUP_NOTIFY,
                 (_k("RESEND_API_KEY", "API key"), _k("RESEND_FROM_EMAIL", "From address", secret=False)),
                 test=None, balance=None),
    ResourceSpec("jira", "Jira", GROUP_NOTIFY,
                 (_k("JIRA_SITE_URL", "Site URL", secret=False), _k("JIRA_USER_EMAIL", "User email", secret=False),
                  _k("JIRA_API_TOKEN", "API token"), _k("JIRA_PROJECT_KEY", "Project key", secret=False)),
                 test=None, balance=None),
    ResourceSpec("linear", "Linear", GROUP_NOTIFY, (_k("LINEAR_API_KEY", "API key"),),
                 test=None, balance=None),
    ResourceSpec("smtp", "SMTP", GROUP_NOTIFY,
                 (_k("SMTP_HOST", "Host", secret=False), _k("SMTP_PORT", "Port", secret=False),
                  _k("SMTP_USER", "User", secret=False), _k("SMTP_PASSWORD", "Password"),
                  _k("SMTP_FROM", "From address", secret=False)),
                 test=None, balance=None),
    # ----- Bounty platforms ---------------------------------------------------
    ResourceSpec("hackerone", "HackerOne", GROUP_BOUNTY,
                 (_k("HACKERONE_API_USERNAME", "Username", secret=False), _k("HACKERONE_API_TOKEN", "API token")),
                 test=None, balance=None),
    ResourceSpec("bugcrowd", "Bugcrowd", GROUP_BOUNTY, (_k("BUGCROWD_API_TOKEN", "API token"),),
                 test=None, balance=None),
    # ----- Infrastructure -----------------------------------------------------
    ResourceSpec("minio", "MinIO / S3", GROUP_INFRA,
                 (_k("MINIO_ENDPOINT", "Endpoint", secret=False), _k("MINIO_ACCESS_KEY", "Access key"),
                  _k("MINIO_SECRET_KEY", "Secret key"), _k("MINIO_PUBLIC_URL", "Public URL", secret=False)),
                 test=None, balance=None, note="Restart recommended for datastore changes."),
    ResourceSpec("otel", "OpenTelemetry", GROUP_INFRA,
                 (_k("OTEL_OTLP_ENDPOINT", "OTLP endpoint", secret=False),),
                 test=None, balance=None),
    # ----- OAST ---------------------------------------------------------------
    ResourceSpec("oast", "OAST base domain", GROUP_OAST,
                 (_k("ARGUS_OAST_BASE_DOMAIN", "Base domain", secret=False),),
                 test=None, balance=None,
                 note="Point ARGUS at your own interactsh/OAST domain."),
)


def all_env_names() -> list[str]:
    return [f.env_name for spec in CATALOG for f in spec.fields]


def by_id(resource_id: str) -> ResourceSpec | None:
    for spec in CATALOG:
        if spec.id == resource_id:
            return spec
    return None


def groups() -> list[str]:
    seen: list[str] = []
    for spec in CATALOG:
        if spec.group not in seen:
            seen.append(spec.group)
    return seen


__all__ = [
    "CATALOG",
    "CredentialField",
    "ResourceSpec",
    "all_env_names",
    "by_id",
    "groups",
]
