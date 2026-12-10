"""Score windows with a saved Stage-1 model and write gated escalations to JSONL.

Outputs full window records with `stage1_prob` attached for downstream Stage-2
dataset generation. Pass a model trained on a disjoint split to avoid in-sample
escalation bias.
"""

from __future__ import annotations

import argparse
import glob
import json
from pathlib import Path

import joblib
import pandas as pd

from model.stage1.calibrated import Stage1Model  # noqa: F401
from model.stage1.gate import Thresholds, route
from pipeline.features import CATEGORICAL, FEATURES


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--windows", required=True)
    ap.add_argument("--model", default="cic_strat/models/stage1.joblib")
    ap.add_argument("--thresholds", default="cic_strat/models/thresholds.json")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    model = joblib.load(a.model)
    t = json.loads(Path(a.thresholds).read_text())
    taus = Thresholds(**{k: v for k, v in t.items()
                         if k in ("tau_low", "dns_max_entropy", "iat_cv_max",
                                  "min_beacon_flows", "tau_high")})
    rows = [json.loads(l) for p in sorted(glob.glob(a.windows))
            for l in Path(p).read_text().splitlines() if l.strip()]
    df = pd.DataFrame([r["features"] for r in rows])
    for c in CATEGORICAL:
        df[c] = df[c].astype("category")
    probs = model.predict_proba(df[FEATURES])[:, 1]

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    kept = mal = 0
    with open(a.out, "w") as fh:
        for r, p in zip(rows, probs):
            decision, _ = route(float(p), r["features"], taus)
            if decision == "ESCALATE":
                r["stage1_prob"] = float(p)
                fh.write(json.dumps(r) + "\n")
                kept += 1
                mal += r["label"] == "MALICIOUS"
    print(f"escalated {kept}/{len(rows)} windows ({mal} malicious) -> {a.out}")


if __name__ == "__main__":
    main()
