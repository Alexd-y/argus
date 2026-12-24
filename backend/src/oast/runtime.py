"""Process-wide OAST runtime composition (PLAN 2026-12-22 §8.6 / E2d).

Builds the production OAST plane once per process:

* ``argus_oast_enabled`` false → plane with :class:`DisabledOASTProvisioner`
  (callers see ``is_oast_active == False`` and keep the legacy placeholder
  path — ``oast.invalid``);
* true → :class:`InteractshOASTProvisioner` + :class:`OASTCorrelator` +
  :class:`InteractshListener` + :class:`OASTPlane` pointed at the
  configured interactsh server (compose service ``interactsh``,
  ``http://interactsh:8080``).

The singleton is lazy and thread-safe; tests reset it via
:func:`reset_oast_runtime` (or patch :func:`get_oast_plane` directly).
"""

from __future__ import annotations

import logging
import threading

from src.core.config import settings
from src.oast.canary import CanaryGenerator
from src.oast.correlator import OASTCorrelator
from src.oast.integration import OASTPlane
from src.oast.interactsh_listener import InteractshListener
from src.oast.interactsh_provisioner import InteractshOASTProvisioner
from src.oast.provisioner import DisabledOASTProvisioner

_logger = logging.getLogger(__name__)

_lock = threading.Lock()
_plane: OASTPlane | None = None


def _build_plane() -> OASTPlane:
    if not settings.argus_oast_enabled:
        _logger.info("oast_runtime_disabled")
        disabled = DisabledOASTProvisioner()
        return OASTPlane(
            provisioner=disabled,
            correlator=OASTCorrelator(disabled),
            canary_generator=CanaryGenerator(),
        )
    provisioner = InteractshOASTProvisioner(base_domain=settings.oast_base_domain)
    correlator = OASTCorrelator(provisioner)
    listener = InteractshListener(provisioner, correlator, settings.oast_server_url)
    _logger.info(
        "oast_runtime_interactsh",
        extra={
            "server_url": settings.oast_server_url,
            "base_domain": settings.oast_base_domain,
        },
    )
    return OASTPlane(
        provisioner=provisioner,
        correlator=correlator,
        canary_generator=CanaryGenerator(),
        listener=listener,
    )


def get_oast_plane() -> OASTPlane:
    """Return the process-wide OAST plane (built lazily, thread-safe)."""
    global _plane
    if _plane is not None:
        return _plane
    with _lock:
        if _plane is not None:
            return _plane
        _plane = _build_plane()
        return _plane


def reset_oast_runtime() -> None:
    """Drop the cached plane (tests / config reload)."""
    global _plane
    with _lock:
        _plane = None


__all__ = ["get_oast_plane", "reset_oast_runtime"]
