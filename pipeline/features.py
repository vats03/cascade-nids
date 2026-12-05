"""19 window-level features for Stage 1 (see docs/PROJECT_PLAN.md, M3)."""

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
assert len(FEATURES) == 19
