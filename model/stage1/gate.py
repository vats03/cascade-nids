"""Stage-1 cascade routing gate.

Clears windows as BENIGN only when calibrated P(malicious) < tau_low and no
heuristic override triggers; all other windows escalate to Stage 2.
"""

from dataclasses import dataclass


@dataclass
class Thresholds:
    tau_low: float
    dns_max_entropy: float = 3.8
    iat_cv_max: float = 0.2
    min_beacon_flows: int = 4
    tau_high: float | None = None  # reporting only


def route(p_malicious: float, feats: dict, t: Thresholds) -> tuple[str, str | None]:
    """Return (decision, override_name) where decision is BENIGN or ESCALATE."""
    if p_malicious >= t.tau_low:
        return "ESCALATE", None
    if feats.get("dns_max_entropy", 0.0) > t.dns_max_entropy:
        return "ESCALATE", "high_dns_entropy"
    cv = feats.get("iat_cv")
    if cv is not None and cv < t.iat_cv_max and feats.get("flow_count", 0) >= t.min_beacon_flows:
        return "ESCALATE", "periodic_beacon"
    return "BENIGN", None
