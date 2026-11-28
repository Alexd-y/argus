"""Noise governor — S7.

A lightweight governor over the existing token/turn budgets and
``assert_execution_allowed`` lease gate. It tracks autonomous-activity volume and
pauses or escalates when rate/volume/failure thresholds are exceeded.

# clean-room reimpl, concept from BaaRai/ARTEX (AGPL), no code copied

Pure + deterministic (no wall-clock — the caller supplies a monotonic tick), so
it is fully unit-testable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class GovernorAction(StrEnum):
    ALLOW = "allow"
    PAUSE = "pause"
    ESCALATE = "escalate"


@dataclass(frozen=True)
class GovernorDecision:
    action: GovernorAction
    reason: str

    @property
    def allowed(self) -> bool:
        return self.action is GovernorAction.ALLOW


@dataclass
class NoiseGovernor:
    """Threshold governor over call count, cumulative cost, and failure streaks.

    - more than ``max_calls`` registered calls  -> PAUSE (rate/volume ceiling),
    - cumulative cost over ``max_cost``          -> ESCALATE (budget breach),
    - ``max_consecutive_failures`` in a row      -> ESCALATE (thrashing).
    """

    max_calls: int = 100
    max_cost: float = 1.0
    max_consecutive_failures: int = 5

    _calls: int = field(default=0, init=False)
    _cost: float = field(default=0.0, init=False)
    _consecutive_failures: int = field(default=0, init=False)

    def register(self, cost: float = 0.0, *, failed: bool = False) -> GovernorDecision:
        """Register one autonomous action and return the governor's decision."""
        self._calls += 1
        self._cost += max(0.0, float(cost))
        self._consecutive_failures = self._consecutive_failures + 1 if failed else 0

        if self._consecutive_failures >= self.max_consecutive_failures:
            return GovernorDecision(
                GovernorAction.ESCALATE,
                f"consecutive failures {self._consecutive_failures} >= {self.max_consecutive_failures}",
            )
        if self._cost > self.max_cost:
            return GovernorDecision(
                GovernorAction.ESCALATE, f"cost {self._cost:.4f} > budget {self.max_cost:.4f}"
            )
        if self._calls > self.max_calls:
            return GovernorDecision(
                GovernorAction.PAUSE, f"call volume {self._calls} > {self.max_calls}"
            )
        return GovernorDecision(GovernorAction.ALLOW, "within thresholds")

    @property
    def calls(self) -> int:
        return self._calls

    @property
    def cost(self) -> float:
        return round(self._cost, 6)

    def reset(self) -> None:
        self._calls = 0
        self._cost = 0.0
        self._consecutive_failures = 0
