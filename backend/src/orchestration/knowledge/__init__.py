"""BugHunter knowledge layer (S4 — Top-10 security integration).

Imports Claude-BugHunter vulnerability-class playbooks (MIT code + CC BY 4.0
content, attribution: Sachin Sharma) as prompt-registry / RAG knowledge, and
implements the "7-Question Gate" as a structural pre-submit gate over the
arbiter: a candidate of class X is not CONFIRMED until its class's questions
pass. Gated by ``settings.knowledge_bughunter_enabled``.
"""

from src.orchestration.knowledge.seven_question_gate import (
    GateQuestion,
    GateResult,
    SevenQuestionGate,
    gate_confirmation_tier,
)

__all__ = [
    "GateQuestion",
    "GateResult",
    "SevenQuestionGate",
    "gate_confirmation_tier",
]
