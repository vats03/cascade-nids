"""Evasion transforms change the feature(s) each tactic would, and leave the input
untouched (they return copies), so the audit perturbs cleanly."""
from scripts.evasion_audit import decoy_flows, dns_splitting, jitter, low_and_slow, packet_padding


def _f():
    return {"flow_count": 6, "unique_dst_ips": 2, "unique_dst_ports": 3,
            "orig_bytes_sum": 100, "resp_bytes_sum": 200, "byte_ratio": 0.5, "pkt_ratio": 0.5,
            "iat_mean": 1.0, "iat_std": 0.05, "iat_cv": 0.05, "duration_mean": 1.0,
            "duration_max": 2.0, "failed_conn_ratio": 0.0, "dominant_proto": "tcp",
            "dns_query_count": 1, "dns_nxdomain_ratio": 0.0, "dns_max_entropy": 4.2,
            "tls_unique_sni_count": 1, "tls_missing_sni_ratio": 0.0}


def test_jitter_raises_iat_cv():
    orig = _f()
    out = jitter(orig)
    assert out["iat_cv"] >= 0.5 and out["iat_std"] > orig["iat_std"]
    assert orig["iat_cv"] == 0.05            # input untouched (copy)


def test_packet_padding_scales_bytes_and_ratio():
    out = packet_padding(_f())
    assert out["orig_bytes_sum"] == 300 and out["resp_bytes_sum"] == 600
    assert abs(out["byte_ratio"] - 300 / 601) < 1e-6


def test_decoy_flows_adds_flows_and_destinations():
    out = decoy_flows(_f())
    assert out["flow_count"] == 26 and out["unique_dst_ips"] == 12 and out["unique_dst_ports"] == 13


def test_low_and_slow_stretches_and_thins():
    out = low_and_slow(_f())
    assert out["duration_max"] > _f()["duration_max"] and out["iat_mean"] > _f()["iat_mean"]
    assert out["flow_count"] <= _f()["flow_count"]


def test_dns_splitting_normalises_entropy_under_threshold():
    out = dns_splitting(_f())
    assert out["dns_max_entropy"] <= 3.0 and out["dns_query_count"] > _f()["dns_query_count"]
