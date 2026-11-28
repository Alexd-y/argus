"""Coverage ledger — S3.

A unit of coverage is ``{unit_kind, unit_ref} x check_class`` with a status of
``unchecked | checked | gap``. The ledger is an in-memory accumulator that the
phase handlers feed; it is persisted to the ``coverage_ledger`` table (see
``models.py``) and rendered as an "asset test coverage" section.

# clean-room reimpl, concept from cloudflare/security-audit-skill (MIT, vendored schema)

Pure logic only (no DB, no I/O) so it is unit-testable offline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class CoverageUnitKind(StrEnum):
    """What kind of thing is (or is not) being covered."""

    ASSET = "asset"
    ENDPOINT = "endpoint"
    TRUST_BOUNDARY = "trust_boundary"
    INPUT_SURFACE = "input_surface"


class CheckStatus(StrEnum):
    """Coverage status of one unit x check-class."""

    UNCHECKED = "unchecked"
    CHECKED = "checked"
    GAP = "gap"


_UnitKey = tuple[str, str, str]  # (unit_kind, unit_ref, check_class)


def _norm(value: str) -> str:
    return (value or "").strip()


@dataclass
class CoverageLedger:
    """In-memory coverage accumulator keyed by (unit_kind, unit_ref, check_class)."""

    _status: dict[_UnitKey, CheckStatus] = field(default_factory=dict)

    # -- key helpers --------------------------------------------------------
    @staticmethod
    def _key(unit_kind: str, unit_ref: str, check_class: str) -> _UnitKey:
        kind = CoverageUnitKind(_norm(unit_kind).lower())
        return (kind.value, _norm(unit_ref), _norm(check_class).lower())

    # -- mutation -----------------------------------------------------------
    def declare(self, unit_kind: str, unit_ref: str, check_class: str) -> None:
        """Register a unit as in-scope (``unchecked``) if not already present."""
        key = self._key(unit_kind, unit_ref, check_class)
        self._status.setdefault(key, CheckStatus.UNCHECKED)

    def mark_checked(self, unit_kind: str, unit_ref: str, check_class: str) -> None:
        self._status[self._key(unit_kind, unit_ref, check_class)] = CheckStatus.CHECKED

    def mark_gap(self, unit_kind: str, unit_ref: str, check_class: str) -> None:
        """Mark a unit as a coverage gap (in scope but not meaningfully checked)."""
        self._status[self._key(unit_kind, unit_ref, check_class)] = CheckStatus.GAP

    def finalize_gaps(self) -> None:
        """Promote every remaining ``unchecked`` unit to a ``gap`` (end-of-scan)."""
        for key, status in list(self._status.items()):
            if status is CheckStatus.UNCHECKED:
                self._status[key] = CheckStatus.GAP

    # -- query --------------------------------------------------------------
    def status_of(self, unit_kind: str, unit_ref: str, check_class: str) -> CheckStatus | None:
        return self._status.get(self._key(unit_kind, unit_ref, check_class))

    def gaps(self) -> list[dict[str, str]]:
        """Return every unit currently in ``gap`` status."""
        return [
            {"unit_kind": k[0], "unit_ref": k[1], "check_class": k[2]}
            for k, v in sorted(self._status.items())
            if v is CheckStatus.GAP
        ]

    def rows(self) -> list[dict[str, str]]:
        """Deterministic full dump (sorted) for persistence / rendering."""
        return [
            {"unit_kind": k[0], "unit_ref": k[1], "check_class": k[2], "status": v.value}
            for k, v in sorted(self._status.items())
        ]

    def summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in CheckStatus}
        for v in self._status.values():
            counts[v.value] += 1
        counts["total"] = len(self._status)
        return counts

    def coverage_ratio(self) -> float:
        """Fraction of in-scope units that were actually checked (0.0..1.0)."""
        total = len(self._status)
        if total == 0:
            return 0.0
        checked = sum(1 for v in self._status.values() if v is CheckStatus.CHECKED)
        return round(checked / total, 4)
