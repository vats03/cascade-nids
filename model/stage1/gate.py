"""Three-way routing: BENIGN / ESCALATE / MALICIOUS, plus heuristic overrides."""
from dataclasses import dataclass


@dataclass
class Thresholds:
    tau_low: float
    tau_high: float
    dns_max_entropy: float = 3.8
    iat_cv_max: float = 0.2
    min_beacon_flows: int = 4


def route(p_malicious: float, feats: dict, t: Thresholds) -> tuple[str, str | None]:
    """Return (decision, override_name)."""
    if p_malicious > t.tau_high:
        return "MALICIOUS", None
    if p_malicious >= t.tau_low:
        return "ESCALATE", None
    if feats.get("dns_max_entropy", 0.0) > t.dns_max_entropy:
        return "ESCALATE", "high_dns_entropy"
    cv = feats.get("iat_cv")
    if cv is not None and cv < t.iat_cv_max and feats.get("flow_count", 0) >= t.min_beacon_flows:
        return "ESCALATE", "periodic_beacon"
    return "BENIGN", None
