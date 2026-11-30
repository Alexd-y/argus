"""D-OFF-01..12 offensive directive golden fixtures + sha256 manifest + phase map.

Spec: docs/develop/PROMPT-selfhosted-stack-DETAILED.md Part III.
The 12 directives are committed as a sha256-manifested golden fixture (tamper-
evident, mirroring src/orchestration/prompt_integrity), each validating against
PentestDirective, each with a DirectiveKind that maps to a real ScanPhase.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.cairn.directives.fixtures_integrity import (
    GOLDEN_FIXTURE_NAME,
    verify_json_fixtures,
)
from src.cairn.directives.phase_map import DIRECTIVE_KIND_TO_PHASE, directive_phase
from src.cairn.directives.schemas import DirectiveKind, Intrusiveness, PentestDirective
from src.orchestration.phases import ScanPhase

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "cairn"

# The design decision this fixture encodes: which kind each D-OFF directive is.
EXPECTED_KIND: dict[str, str] = {
    "D-OFF-01": "broad_recon_goal",
    "D-OFF-02": "data_exposure_proof",
    "D-OFF-03": "port_fingerprint",
    "D-OFF-04": "service_deep_dive",
    "D-OFF-05": "cve_validation",
    "D-OFF-06": "cve_enumeration",
    "D-OFF-07": "cross_correlation",
    "D-OFF-08": "auth_surface",
    "D-OFF-09": "auth_surface",
    "D-OFF-10": "exploit_chain",
    "D-OFF-11": "lateral_movement",
    "D-OFF-12": "negative_result_closure",
}


def _load_golden() -> dict[str, dict]:
    return json.loads((FIXTURES_DIR / GOLDEN_FIXTURE_NAME).read_text(encoding="utf-8"))


def test_phase_map_is_total_over_directive_kinds() -> None:
    # Every DirectiveKind must map to a phase (no silent gaps).
    assert set(DIRECTIVE_KIND_TO_PHASE) == set(DirectiveKind)
    assert all(isinstance(p, ScanPhase) for p in DIRECTIVE_KIND_TO_PHASE.values())


def test_golden_has_exactly_the_twelve_doff_refs() -> None:
    golden = _load_golden()
    assert sorted(golden) == [f"D-OFF-{i:02d}" for i in range(1, 13)]


@pytest.mark.parametrize("ref", [f"D-OFF-{i:02d}" for i in range(1, 13)])
def test_each_directive_validates_and_is_well_formed(ref: str) -> None:
    golden = _load_golden()
    directive = PentestDirective.model_validate(golden[ref])
    assert directive.kind.value == EXPECTED_KIND[ref]
    assert directive.success_criterion.strip()
    assert directive.unknown_handling.strip()  # provability gate note is mandatory
    assert directive.directive_text.strip()
    # Clamp invariant: a directive must never request destructive intrusiveness.
    assert directive.intrusiveness is not Intrusiveness.DESTRUCTIVE_FORBIDDEN


@pytest.mark.parametrize("ref", [f"D-OFF-{i:02d}" for i in range(1, 13)])
def test_each_directive_kind_maps_to_a_phase(ref: str) -> None:
    golden = _load_golden()
    kind = DirectiveKind(golden[ref]["kind"])
    assert directive_phase(kind) in ScanPhase


def test_directives_span_recon_vuln_exploitation_phases() -> None:
    golden = _load_golden()
    phases = {directive_phase(DirectiveKind(d["kind"])) for d in golden.values()}
    assert {ScanPhase.RECON, ScanPhase.VULN_ANALYSIS, ScanPhase.EXPLOITATION} <= phases


def test_manifest_is_in_sync_with_fixtures() -> None:
    # Drift guard: regenerate with scripts/cairn_fixtures_manifest.py generate.
    verify_json_fixtures(FIXTURES_DIR)
