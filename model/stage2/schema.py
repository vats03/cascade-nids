"""Stage-2 output schema."""
from typing import Literal

from pydantic import BaseModel, Field


class Verdict(BaseModel):
    verdict: Literal["BENIGN", "MALICIOUS"]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    attack_tier: Literal["NONE", "COMMODITY", "STEALTH_BEACON", "MULTI_STAGE_C2", "EXFIL"]
    mitre_technique: str | None = Field(default=None, pattern=r"^T\d{4}(\.\d{3})?$")
    evidence_flows: list[int] = Field(default_factory=list)
    reasoning: str
