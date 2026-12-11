"""Stage-1 evasion and feature-zeroing audit on malicious windows."""

from __future__ import annotations

import argparse
import copy
import glob
import json
from pathlib import Path


def _load_malicious(windows_glob: str) -> list[dict]:
    rows = [
        json.loads(l)
        for p in sorted(glob.glob(windows_glob))
        for l in Path(p).read_text().splitlines()
        if l.strip()
    ]
    return [r for r in rows if r.get("label") == "MALICIOUS"]


def jitter(f):
    f = copy.deepcopy(f)
    f["iat_cv"] = max(f.get("iat_cv", 0.0), 0.5)
    f["iat_std"] = f.get("iat_std", 0.0) * 3 + 1.0
    return f


def packet_padding(f):
    f = copy.deepcopy(f)
    f["orig_bytes_sum"] *= 3
    f["resp_bytes_sum"] = f.get("resp_bytes_sum", 0) * 3
    f["byte_ratio"] = f["orig_bytes_sum"] / (f["resp_bytes_sum"] + 1)
    return f


def decoy_flows(f):
    f = copy.deepcopy(f)
    f["flow_count"] += 20
    f["unique_dst_ips"] += 10
    f["unique_dst_ports"] = f.get("unique_dst_ports", 1) + 10
    return f


def low_and_slow(f):
    f = copy.deepcopy(f)
    f["duration_mean"] = f.get("duration_mean", 0.0) * 5 + 30
    f["duration_max"] = f.get("duration_max", 0.0) * 5 + 60
    f["iat_mean"] = f.get("iat_mean", 0.0) * 5 + 10
    f["flow_count"] = max(2, f["flow_count"] // 3)
    return f


def dns_splitting(f):
    f = copy.deepcopy(f)
    f["dns_query_count"] = f.get("dns_query_count", 0) * 3 + 5
    f["dns_max_entropy"] = min(f.get("dns_max_entropy", 0.0), 3.0)
    return f


EVASIONS = {
    "jitter": jitter,
    "packet_padding": packet_padding,
    "decoy_flows": decoy_flows,
    "low_and_slow": low_and_slow,
    "dns_splitting": dns_splitting,
}
AUDIT_FEATURES = [
    "iat_cv",
    "dns_max_entropy",
    "orig_bytes_sum",
    "resp_bytes_sum",
    "flow_count",
    "failed_conn_ratio",
    "duration_max",
]


def _scorer(model_path, thresholds_path):
    import joblib
    import pandas as pd
    from model.stage1.calibrated import Stage1Model  # noqa: F401
    from model.stage1.gate import Thresholds, route
    from pipeline.features import CATEGORICAL, FEATURES

    model = joblib.load(model_path)
    taus = Thresholds(**{
        k: v
        for k, v in json.loads(Path(thresholds_path).read_text()).items()
        if k in ("tau_low", "dns_max_entropy", "iat_cv_max", "min_beacon_flows", "tau_high")
    })

    def escalated(feat_dicts: list[dict]) -> float:
        df = pd.DataFrame(feat_dicts)
        for c in CATEGORICAL:
            df[c] = df[c].astype("category")
        probs = model.predict_proba(df[FEATURES])[:, 1]
        n = sum(route(float(p), f, taus)[0] == "ESCALATE" for p, f in zip(probs, feat_dicts))
        return n / len(feat_dicts) if feat_dicts else 0.0

    return escalated


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--windows", default="data/windows_cic/*.jsonl")
    ap.add_argument("--model", default="cic_strat/models/stage1.joblib")
    ap.add_argument("--thresholds", default="cic_strat/models/thresholds.json")
    ap.add_argument("--out", default="reports/evasion_audit.json")
    a = ap.parse_args()

    mal = _load_malicious(a.windows)
    feats = [r["features"] for r in mal]
    escalated = _scorer(a.model, a.thresholds)
    base = escalated(feats)

    evasion = {name: round(escalated([fn(f) for f in feats]), 3) for name, fn in EVASIONS.items()}

    leakage = {}
    for feat in AUDIT_FEATURES:
        corrupted = []
        for f in feats:
            g = copy.deepcopy(f)
            g[feat] = 0.0
            corrupted.append(g)
        leakage[feat] = round(escalated(corrupted), 3)

    out = {
        "malicious_windows": len(mal),
        "baseline_escalation_recall": round(base, 3),
        "escalation_recall_under_evasion": evasion,
        "escalation_recall_with_feature_zeroed": leakage,
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
