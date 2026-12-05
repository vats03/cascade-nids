"""Build dashboard/demo_events.json from pipeline output so the hosted Streamlit app shows
real recorded detections (no backend needed). Verdicts reflect the Stage-1 gate; Stage-2
LLM verdict/reasoning are merged from a stage2 outputs file (window_id -> JSON) when the
fine-tune is deployed, otherwise left pending. Run on a machine with the model + libomp.
"""
from __future__ import annotations

import argparse
import glob
import json
from pathlib import Path

import joblib
import pandas as pd

from model.stage1.calibrated import Stage1Model  # noqa: F401  (unpickle)
from model.stage1.gate import Thresholds, route
from pipeline.features import CATEGORICAL, FEATURES


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--windows", required=True)
    ap.add_argument("--model", default="cic_strat/models/stage1.joblib")
    ap.add_argument("--thresholds", default="cic_strat/models/thresholds.json")
    ap.add_argument("--stage2", default=None, help="optional jsonl: {window_id, stage2_json}")
    ap.add_argument("--out", default="dashboard/demo_events.json")
    ap.add_argument("--limit", type=int, default=1500)
    a = ap.parse_args()

    model = joblib.load(a.model)
    t = json.loads(Path(a.thresholds).read_text())
    taus = Thresholds(**{k: v for k, v in t.items()
                         if k in ("tau_low", "dns_max_entropy", "iat_cv_max",
                                  "min_beacon_flows", "tau_high")})
    s2 = {}
    if a.stage2 and Path(a.stage2).exists():
        for l in Path(a.stage2).read_text().splitlines():
            if l.strip():
                d = json.loads(l)
                s2[d["window_id"]] = d.get("stage2_json")

    rows = [json.loads(l) for p in sorted(glob.glob(a.windows))
            for l in Path(p).read_text().splitlines() if l.strip()][: a.limit]
    df = pd.DataFrame([r["features"] for r in rows])
    for c in CATEGORICAL:
        df[c] = df[c].astype("category")
    probs = model.predict_proba(df[FEATURES])[:, 1]

    events = []
    for i, (r, prob) in enumerate(zip(rows, probs)):
        decision, override = route(float(prob), r["features"], taus)
        escalated = decision == "ESCALATE"
        tax = r.get("taxonomy", {})
        s2j = s2.get(r["window_id"])
        verdict = "BENIGN"
        decided = "STAGE1"
        if escalated:
            decided = "STAGE2"
            verdict = "MALICIOUS" if s2j else "ESCALATED"
        events.append({
            "alert_id": r["window_id"], "window_id": r["window_id"],
            "detected_at_utc": f"2017-07-0{1 + i % 5}T{(9 + i % 8):02d}:{i % 60:02d}:00Z",
            "host_ip": r["host"], "verdict": verdict,
            "severity": "HIGH" if escalated else "LOW",
            "attack_tier": r.get("mitre_label"), "mitre_technique_id": r.get("mitre"),
            "owasp_web": tax.get("owasp_web"), "cve": tax.get("cve", []),
            "decided_by": decided, "stage1_prob": round(float(prob), 4),
            "override_name": override, "stage2_json": s2j,
            "mitigation_action": "SIMULATED_ALERT" if escalated else "ALLOW",
            "latency_ms": round(2.0 + (18.0 if escalated else 0.0), 1),
            "ground_truth_label": r.get("mitre_label"),
            "evidence_flows": r.get("evidence_flows", []),
            "serialized_text": r.get("serialized_text", ""),
        })
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(events, indent=0))
    mal = sum(e["verdict"] == "MALICIOUS" for e in events)
    esc = sum(e["decided_by"] == "STAGE2" for e in events)
    print(f"wrote {len(events)} events ({esc} escalated, {mal} malicious) -> {a.out}")


if __name__ == "__main__":
    main()
