"""Window-level feature extraction for Stage 1."""
from __future__ import annotations

from collections import Counter
from statistics import pstdev

from .sanitize import shannon_entropy

FEATURES = [
    # volume
    "flow_count", "unique_dst_ips", "unique_dst_ports", "orig_bytes_sum",
    "resp_bytes_sum", "byte_ratio", "pkt_ratio",
    # timing
    "iat_mean", "iat_std", "iat_cv", "duration_mean", "duration_max",
    # session health
    "failed_conn_ratio", "dominant_proto",
    # application
    "dns_query_count", "dns_nxdomain_ratio", "dns_max_entropy",
    "tls_unique_sni_count", "tls_missing_sni_ratio",
]
CATEGORICAL = ["dominant_proto"]
FAILED_STATES = {"S0", "REJ", "RSTO", "RSTR"}
assert len(FEATURES) == 19


def compute_features(flows: list[dict]) -> dict:
    n = len(flows)
    ts = sorted(f["ts"] for f in flows)
    iats = [b - a for a, b in zip(ts, ts[1:])]
    orig_b = sum(f["orig_bytes"] for f in flows)
    resp_b = sum(f["resp_bytes"] for f in flows)
    orig_p = sum(f["orig_pkts"] for f in flows)
    resp_p = sum(f["resp_pkts"] for f in flows)
    durs = [f["duration"] for f in flows]

    dns = [d for f in flows for d in f["dns"]]
    nxdomain = sum(1 for d in dns if d.get("rcode_name") == "NXDOMAIN")
    dns_entropy = max((shannon_entropy(str(d.get("query", "")).lower().split(".")[0]) for d in dns),
                      default=0.0)
    ssl = [s for f in flows for s in f["ssl"]]
    snis = [s.get("server_name") for s in ssl]
    missing_sni = sum(1 for s in snis if not s)

    iat_mean = sum(iats) / len(iats) if iats else 0.0
    iat_std = pstdev(iats) if len(iats) >= 2 else 0.0

    return {
        "flow_count": n,
        "unique_dst_ips": len({f["resp_h"] for f in flows}),
        "unique_dst_ports": len({f["resp_p"] for f in flows}),
        "orig_bytes_sum": orig_b,
        "resp_bytes_sum": resp_b,
        "byte_ratio": orig_b / (resp_b + 1),
        "pkt_ratio": orig_p / (resp_p + 1),
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        # None when there is no usable timing (a single flow or a simultaneous burst, iat_mean==0),
        # so the periodic_beacon heuristic does not fire on zero-jitter bursts. A real beacon has
        # iat_mean > 0 and a small/zero iat_cv, which still trips the heuristic.
        "iat_cv": (iat_std / iat_mean) if iat_mean > 0 else None,
        "duration_mean": (sum(durs) / n) if n else 0.0,
        "duration_max": max(durs, default=0.0),
        "failed_conn_ratio": (sum(1 for f in flows if f["conn_state"] in FAILED_STATES) / n)
                             if n else 0.0,
        "dominant_proto": Counter(f["proto"] for f in flows).most_common(1)[0][0] if n else "none",
        "dns_query_count": len(dns),
        "dns_nxdomain_ratio": (nxdomain / len(dns)) if dns else 0.0,
        "dns_max_entropy": dns_entropy,
        "tls_unique_sni_count": len({s for s in snis if s}),
        "tls_missing_sni_ratio": (missing_sni / len(ssl)) if ssl else 0.0,
    }
