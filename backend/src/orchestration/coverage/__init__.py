"""Coverage ledger + disprove-verifier (S3 — Top-10 security integration).

Core provability layer. The coverage ledger tracks which {asset / endpoint /
trust-boundary / input-surface} x {check-class} units have been checked vs left
as gaps (an "asset test coverage" view on top of phase_inputs/phase_outputs).
The disprove-verifier is a fresh local-LLM pass whose sole job is to *refute* a
candidate finding before it may be marked CONFIRMED — directly serving
``verified_finding_precision``.

Architecture model adopted (re-implemented, not copied) from
cloudflare/security-audit-skill (MIT): the coverage-ledger structure and the
"disprove-the-candidate verifier". Vendored schema + validators live under
``src/reports/schema/vendor/cloudflare/``. Gated by
``settings.audit_coverage_ledger_enabled``.
"""

from src.orchestration.coverage.coverage_ledger import (
    CheckStatus,
    CoverageLedger,
    CoverageUnitKind,
)
from src.orchestration.coverage.disprove_verifier import (
    DisproveStatus,
    DisproveVerdict,
    apply_disprove_cap,
    disprove_candidate,
    status_to_evidence_tier,
)

__all__ = [
    "CheckStatus",
    "CoverageLedger",
    "CoverageUnitKind",
    "DisproveStatus",
    "DisproveVerdict",
    "apply_disprove_cap",
    "disprove_candidate",
    "status_to_evidence_tier",
]
