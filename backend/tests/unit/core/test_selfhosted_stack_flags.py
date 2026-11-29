"""Self-hosted stack feature flags (A1-A4, B1-B5) — spec Part IV.

These 10 boolean flags default TRUE (spec "Флаги (все TRUE)"): the flag enables
the capability; execution mode + scope still gate intrusiveness and egress.
"""
from __future__ import annotations

import pytest

from src.core import config as core_config

SELFHOSTED_STACK_FLAGS = (
    "scanner_nuclei_enabled",
    "dast_zap_enabled",
    "dast_burp_enabled",
    "osint_spiderfoot_enabled",
    "spiderfoot_external_modules_enabled",
    "nuclei_selfhosted_oast_enabled",
    "monitoring_wazuh_enabled",
    "auth_keycloak_oidc_enabled",
    "secrets_bitwarden_enabled",
    "lab_pihole_dns_enabled",
)


@pytest.mark.parametrize("name", SELFHOSTED_STACK_FLAGS)
def test_flag_is_declared_bool_defaulting_true(name: str) -> None:
    field = core_config.Settings.model_fields.get(name)
    assert field is not None, f"Settings is missing flag {name!r}"
    assert field.default is True, f"{name} must default True (spec Part IV)"


@pytest.mark.parametrize("name", SELFHOSTED_STACK_FLAGS)
def test_flag_present_on_singleton(name: str) -> None:
    assert isinstance(getattr(core_config.settings, name), bool)


def test_flag_env_override_binds_upper_snake(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAST_ZAP_ENABLED", "false")
    fresh = core_config.Settings()
    assert fresh.dast_zap_enabled is False
