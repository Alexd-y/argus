from pydantic import BaseModel

from src.pipeline.contracts.evidence_scales import EvidenceGateName

# Shared scale alias (R-5.1.3) — single definition in evidence_scales. The
# canonical tier->gate derivation is evidence_scales.evidence_gate_for_tier;
# ``calculate_evidence_gate`` below is a distinct axis (it scores PoC-field
# completeness from raw inputs, not from a tier) and is intentionally retained.
EvidenceGate = EvidenceGateName


class EvidenceQuality(BaseModel):
    evidence_gate: EvidenceGate = "candidate"
    required_evidence_count: int = 0
    current_evidence_count: int = 0
    missing_evidence: list[str] = []


def calculate_evidence_gate(quality: EvidenceQuality) -> EvidenceGate:
    if quality.current_evidence_count >= quality.required_evidence_count:
        return "validated"
    if quality.current_evidence_count >= quality.required_evidence_count * 0.7:
        return "observed"
    if quality.current_evidence_count > 0:
        return "candidate"
    return "inconclusive"
