"""Tier 1 trainer smoke test on synthetic windows across runs (no real data needed)."""
import json
import random

from model.stage1.train import train
from pipeline.features import FEATURES


def _window(label: str, run_id: str, rng: random.Random) -> dict:
    """Malicious windows: regular low-jitter beacons, some DNS. Benign: bursty, varied."""
    if label == "MALICIOUS":
        feats = {"flow_count": rng.randint(8, 20), "unique_dst_ips": rng.randint(1, 2),
                 "unique_dst_ports": rng.randint(1, 2), "orig_bytes_sum": rng.randint(2000, 6000),
                 "resp_bytes_sum": rng.randint(400, 900), "byte_ratio": rng.uniform(3, 8),
                 "pkt_ratio": rng.uniform(1.2, 2.0), "iat_mean": rng.uniform(13, 16),
                 "iat_std": rng.uniform(0.5, 2.0), "iat_cv": rng.uniform(0.03, 0.15),
                 "duration_mean": rng.uniform(0.1, 0.3), "duration_max": rng.uniform(0.3, 0.6),
                 "failed_conn_ratio": rng.uniform(0.0, 0.2), "dominant_proto": "tcp",
                 "dns_query_count": rng.randint(1, 4), "dns_nxdomain_ratio": rng.uniform(0, 0.3),
                 "dns_max_entropy": rng.uniform(3.0, 4.2), "tls_unique_sni_count": 1,
                 "tls_missing_sni_ratio": rng.uniform(0.0, 0.3)}
    else:
        feats = {"flow_count": rng.randint(3, 12), "unique_dst_ips": rng.randint(1, 4),
                 "unique_dst_ports": rng.randint(2, 6), "orig_bytes_sum": rng.randint(500, 3000),
                 "resp_bytes_sum": rng.randint(2000, 9000), "byte_ratio": rng.uniform(0.1, 0.8),
                 "pkt_ratio": rng.uniform(0.3, 1.0), "iat_mean": rng.uniform(5, 15),
                 "iat_std": rng.uniform(4, 12), "iat_cv": rng.uniform(0.6, 1.8),
                 "duration_mean": rng.uniform(0.05, 0.4), "duration_max": rng.uniform(0.2, 1.2),
                 "failed_conn_ratio": rng.uniform(0.0, 0.3), "dominant_proto": "tcp",
                 "dns_query_count": rng.randint(0, 3), "dns_nxdomain_ratio": 0.0,
                 "dns_max_entropy": rng.uniform(1.5, 3.0), "tls_unique_sni_count": rng.randint(1, 3),
                 "tls_missing_sni_ratio": rng.uniform(0.0, 0.2)}
    assert set(feats) == set(FEATURES)
    return {"window_id": f"w{rng.random()}", "run_id": run_id, "host": "h",
            "start_ts": 0, "label": label, "mitre": "T1071.001" if label == "MALICIOUS" else None,
            "features": feats, "serialized_text": ""}


def test_train_runs_and_scores(tmp_path):
    rng = random.Random(0)
    wdir = tmp_path / "windows"
    wdir.mkdir()
    for r in range(6):  # 6 runs -> run-level split
        rid = f"run_{r:02d}"
        rows = [_window("MALICIOUS" if i % 2 else "BENIGN", rid, rng) for i in range(20)]
        (wdir / f"{rid}.jsonl").write_text("\n".join(json.dumps(x) for x in rows))

    cfg = {"seed": 42, "lightgbm": {"min_child_samples": 5},
           "gate": {"benign_clear_fraction": 0.85,
                    "heuristics": {"dns_max_entropy": 3.8, "iat_cv_max": 0.2,
                                   "min_beacon_flows": 4}}}
    m = train(str(wdir / "*.jsonl"), str(tmp_path), cfg)

    assert m["split_mode"].startswith("run-level")
    assert m["n_windows"] == 120
    assert 0.0 <= m["pr_auc"] <= 1.0
    assert 0.0 <= m["recall_at_1pct_fpr"] <= 1.0
    assert 0.0 <= m["tau_low"] <= 0.5
    assert 0.0 <= m["gate_miss_rate"] <= 1.0
    assert 0.0 <= m["benign_clear_rate"] <= 1.0
    assert (tmp_path / "models" / "stage1.joblib").exists()
    assert (tmp_path / "models" / "thresholds.json").exists()
    # separable synthetic classes -> the model should do clearly better than chance
    assert m["pr_auc"] > 0.7
