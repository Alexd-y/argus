"""Credential-testing authorization policy.

Encodes the engagement rule (§2, plan 2026-12-22): an explicitly-enabled
credential-testing config is ALWAYS honoured — on any profile — because scan
data is collected uniformly and the product tier only cuts report output.
Full Surface (``scan_profile=deep`` / LAB execution) additionally receives
ARGUS's bounded default set when the operator supplies no config, so
WSTG-ATHN-02/03 runs without hand-specified credentials. A light scan
WITHOUT an explicit config still never auto-brute-forces (``None`` stays
``None``) — the account-locking guard applies to automatic brute-force only.

For Full Surface, when the operator supplies no (or a disabled) credential-testing
config, ARGUS provides a bounded default drawn from its own wordlist base
(curated default-credentials + top username/password lists), so the pipeline can
run WSTG-ATHN-02/03 without the operator hand-specifying credentials. The actual
``login_url`` is discovered during recon; username candidates can be augmented by
OSINT/LLM permutations downstream.
"""

from __future__ import annotations

from src.orchestration.auth_config import CredentialTestConfig

#: Profiles / execution modes that authorize credential brute-force.
FULL_SURFACE_PROFILES: frozenset[str] = frozenset({"deep"})
FULL_SURFACE_EXECUTION_MODES: frozenset[str] = frozenset({"lab", "lab_unrestricted"})


def is_full_surface(
    *,
    scan_profile: str | None = None,
    execution_mode: str | None = None,
) -> bool:
    """True when the scan is a Full Surface engagement (brute-force authorized)."""
    if scan_profile and str(scan_profile).strip().lower() in FULL_SURFACE_PROFILES:
        return True
    return bool(
        execution_mode and str(execution_mode).strip().lower() in FULL_SURFACE_EXECUTION_MODES
    )


def default_full_surface_credential_testing() -> CredentialTestConfig:
    """ARGUS's bounded default credential-testing set for Full Surface scans."""
    return CredentialTestConfig(
        enabled=True,
        credential_pair_wordlist="argus-default-credentials",
        username_wordlist="seclists-usernames-top",
        password_wordlist="seclists-passwords-top1000",
        max_attempts=500,
        rate_per_minute=60,
        lockout_aware=True,
        stop_on_success=True,
    )


def resolve_credential_testing(
    config: CredentialTestConfig | None,
    *,
    scan_profile: str | None = None,
    execution_mode: str | None = None,
) -> CredentialTestConfig | None:
    """Apply the credential-testing authorization rule to a config.

    * Explicitly-enabled config → kept as-is on ANY profile (§2: data is
      always collected; the product tier only cuts report output).
    * Full Surface with a missing/disabled config → ARGUS's bounded default set.
    * Any other profile without a config → ``None`` stays ``None`` (no
      automatic brute-force on light scans).
    """
    if config is not None and config.enabled:
        return config
    if is_full_surface(scan_profile=scan_profile, execution_mode=execution_mode):
        return default_full_surface_credential_testing()
    return config


__all__ = [
    "FULL_SURFACE_EXECUTION_MODES",
    "FULL_SURFACE_PROFILES",
    "default_full_surface_credential_testing",
    "is_full_surface",
    "resolve_credential_testing",
]
