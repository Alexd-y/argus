"""B-class self-hosted services are opt-in, resource-bounded, and port-closed.

Spec PROMPT-selfhosted-stack Part I B1-B5 + Part IV: Wazuh/Keycloak/Bitwarden/
Pi-hole/Headscale are services (never pentest-pipeline), off by default, no host
ports. They live in a SEPARATE opt-in overlay (docker-compose.selfhosted.yml) so
the core base compose parses and deploys with zero B-class secrets — their
`${...:?required}` guards only resolve when the overlay is layered in. Pure
YAML-shape checks — no Docker needed.
"""
from __future__ import annotations

from pathlib import Path

import yaml

_REPO = Path(__file__).resolve().parents[4]
_BASE_COMPOSE = _REPO / "infra" / "docker-compose.yml"
_COMPOSE = _REPO / "infra" / "docker-compose.selfhosted.yml"

B_SERVICES = frozenset(
    {"argus-wazuh", "argus-keycloak", "argus-bitwarden", "argus-pihole", "argus-headscale"}
)


def _services() -> dict:
    data = yaml.safe_load(_COMPOSE.read_text(encoding="utf-8"))
    return data["services"]


def test_overlay_is_separate_file_and_base_has_no_b_services() -> None:
    # The whole point of the split: the base compose must NOT define any B-class
    # service, so `docker compose -f docker-compose.yml ...` needs no B secrets.
    assert _COMPOSE.is_file(), "the self-hosted overlay file must exist"
    base = yaml.safe_load(_BASE_COMPOSE.read_text(encoding="utf-8"))
    base_services = set(base.get("services", {}))
    assert not (B_SERVICES & base_services), "B-class services must not be in the base compose"


def test_prod_compose_parses_as_yaml() -> None:
    assert isinstance(_services(), dict)


def test_all_b_class_services_present_and_profile_gated() -> None:
    services = _services()
    for name in B_SERVICES:
        assert name in services, f"missing B-class service {name}"
        assert services[name].get("profiles"), f"{name} must be profile-gated (opt-in)"


def test_b_class_services_declare_resource_limits() -> None:
    services = _services()
    for name in B_SERVICES:
        limits = services[name].get("deploy", {}).get("resources", {}).get("limits")
        assert limits and "memory" in limits, f"{name} must bound memory"


def test_b_class_services_publish_no_host_ports_in_prod() -> None:
    services = _services()
    for name in B_SERVICES:
        assert "ports" not in services[name], f"{name} must not publish host ports in prod compose"


def test_b_class_services_restart_unless_stopped() -> None:
    services = _services()
    for name in B_SERVICES:
        assert services[name].get("restart") == "unless-stopped"


def test_b_class_services_share_umbrella_selfhosted_profile() -> None:
    # Operator decision (2026-11-30): one-command bring-up of the whole B-stack via
    # `--profile selfhosted`, while each service keeps its own individual profile.
    services = _services()
    for name in B_SERVICES:
        profiles = services[name].get("profiles") or []
        assert "selfhosted" in profiles, f"{name} must join the umbrella 'selfhosted' profile"
        assert len(profiles) >= 2, f"{name} must also keep its own per-service profile"


def test_probe_backed_b_services_declare_healthcheck() -> None:
    # Services with a reliable, auth-free liveness probe must report health so the
    # operator sees ready/not-ready. (Wazuh's API is TLS+auth-gated and Headscale has
    # no built-in HTTP liveness endpoint, so those two are intentionally excluded.)
    services = _services()
    for name in ("argus-keycloak", "argus-bitwarden", "argus-pihole"):
        assert services[name].get("healthcheck", {}).get("test"), f"{name} must declare a healthcheck"
