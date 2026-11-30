"""DirectiveKind → ScanPhase mapping.

The spec (Part III) groups offensive directives under informal labels
(recon / enumeration / authz / exploitation). ARGUS has no ``enumeration`` or
``authz`` ScanPhase, so the real coupling is per *kind*: each DirectiveKind is
owned by exactly one scan phase. ``enumeration`` kinds fold into ``recon``;
``authz`` kinds fold into ``vuln_analysis``.
"""
from __future__ import annotations

from src.cairn.directives.schemas import DirectiveKind
from src.orchestration.phases import ScanPhase

#: Total map over DirectiveKind — every kind is owned by one phase.
DIRECTIVE_KIND_TO_PHASE: dict[DirectiveKind, ScanPhase] = {
    DirectiveKind.BROAD_RECON_GOAL: ScanPhase.RECON,
    DirectiveKind.SERVICE_DEEP_DIVE: ScanPhase.RECON,
    DirectiveKind.PORT_FINGERPRINT: ScanPhase.RECON,
    DirectiveKind.VERSION_PINNING: ScanPhase.RECON,
    DirectiveKind.CVE_ENUMERATION: ScanPhase.VULN_ANALYSIS,
    DirectiveKind.CVE_VALIDATION: ScanPhase.VULN_ANALYSIS,
    DirectiveKind.CROSS_CORRELATION: ScanPhase.VULN_ANALYSIS,
    DirectiveKind.AUTH_SURFACE: ScanPhase.VULN_ANALYSIS,
    DirectiveKind.DATA_EXPOSURE_PROOF: ScanPhase.VULN_ANALYSIS,
    DirectiveKind.EXPLOIT_CHAIN: ScanPhase.EXPLOITATION,
    DirectiveKind.LATERAL_MOVEMENT: ScanPhase.EXPLOITATION,
    DirectiveKind.NEGATIVE_RESULT_CLOSURE: ScanPhase.EXPLOITATION,
}


def directive_phase(kind: DirectiveKind) -> ScanPhase:
    """Return the scan phase that owns *kind* (KeyError-free for any DirectiveKind)."""
    return DIRECTIVE_KIND_TO_PHASE[kind]


__all__ = ["DIRECTIVE_KIND_TO_PHASE", "directive_phase"]
