"""Cascade routing. Stage 1 clears only confidently-benign windows; everything else
(suspicious, uncertain, or heuristically flagged) is escalated to Stage 2 (the LLM),
which makes the verdict and does triage. A window is cleared BENIGN only when the
calibrated P(malicious) is below tau_low and no heuristic fires; so the LLM sees
suspicious windows and low-confidence-benign windows, never the confidently-benign bulk.
"""
from dataclasses import dataclass


@dataclass
class Thresholds:
    tau_low: float                       # clear as benign only below this
    dns_max_entropy: float = 3.8
    iat_cv_max: float = 0.2
    min_beacon_flows: int = 4
    tau_high: float | None = None        # kept for reporting; not used for routing


def route(p_malicious: float, feats: dict, t: Thresholds) -> tuple[str, str | None]:
    """Return (decision, override_name): decision is BENIGN (cleared) or ESCALATE."""
    if p_malicious >= t.tau_low:
        return "ESCALATE", None
    if feats.get("dns_max_entropy", 0.0) > t.dns_max_entropy:
        return "ESCALATE", "high_dns_entropy"
    cv = feats.get("iat_cv")
    if cv is not None and cv < t.iat_cv_max and feats.get("flow_count", 0) >= t.min_beacon_flows:
        return "ESCALATE", "periodic_beacon"
    return "BENIGN", None
