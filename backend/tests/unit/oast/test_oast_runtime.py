"""Unit tests for the OAST runtime singleton (E2d, PLAN §8.6)."""

from __future__ import annotations

import pytest
from src.core.config import settings
from src.oast.interactsh_provisioner import InteractshOASTProvisioner
from src.oast.provisioner import OASTBackendKind
from src.oast.runtime import get_oast_plane, reset_oast_runtime


@pytest.fixture(autouse=True)
def _reset_runtime():
    reset_oast_runtime()
    yield
    reset_oast_runtime()


def test_disabled_plane_is_inactive(monkeypatch):
    monkeypatch.setattr(settings, "argus_oast_enabled", False, raising=False)
    plane = get_oast_plane()
    assert not plane.is_oast_active
    assert plane._provisioner.backend is OASTBackendKind.DISABLED


def test_enabled_plane_is_interactsh(monkeypatch):
    monkeypatch.setattr(settings, "argus_oast_enabled", True, raising=False)
    monkeypatch.setattr(settings, "oast_base_domain", "oast.test.local", raising=False)
    monkeypatch.setattr(settings, "oast_server_url", "http://interactsh:8080", raising=False)
    plane = get_oast_plane()
    assert plane.is_oast_active
    assert isinstance(plane._provisioner, InteractshOASTProvisioner)
    assert plane._provisioner.backend is OASTBackendKind.INTERACTSH
    assert plane._listener is not None


def test_singleton_is_cached_and_resettable():
    first = get_oast_plane()
    assert get_oast_plane() is first
    reset_oast_runtime()
    assert get_oast_plane() is not first
