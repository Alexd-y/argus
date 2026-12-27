"""Hypothesis API request/response schemas."""

from pydantic import BaseModel, Field

from src.recon.schemas.base import HypothesisPriority


class HypothesisCreate(BaseModel):
    """Create hypothesis request."""

    title: str = Field(..., min_length=1, max_length=500)
    description: str | None = None
    category: str = Field(..., min_length=1, max_length=100)
    priority: HypothesisPriority = HypothesisPriority.MEDIUM
    evidence_refs: list[str] = Field(default_factory=list)
    target_id: str | None = None
