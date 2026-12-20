"""Compare window-level LightGBM verdict and MITRE heads against Stage-2 LLM results on held-out Wednesday windows."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

CIC_TRAIN_RUNS = {
    "Friday-WorkingHours",
    "Monday-WorkingHours",
    "Thursday-WorkingHours",
    "Tuesday-WorkingHours",
}
CIC_TEST_RUN = "Wednesday-workingHours"


def _load(path: str) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def _balanced(windows: list[dict], cap: int, seed: int) -> list[dict]:
    """Cap malicious windows per MITRE technique while keeping all benign windows."""
    import random

    rng = random.Random(seed)
    by: dict[str, list[dict]] = defaultdict(list)
    benign = []
    for w in windows:
        if w["label"] == "MALICIOUS":
            by[w.get("mitre") or "unmapped"].append(w)
        else:
            benign.append(w)
    out = list(benign)
    for rows in by.values():
        rng.shuffle(rows)
        out += rows[:cap]
    rng.shuffle(out)
    return out


def _fit_eval(train: list[dict], test: list[dict]) -> dict:
    import lightgbm as lgb
    import numpy as np
    import pandas as pd
    from pipeline.features import CATEGORICAL, FEATURES

    def frame(rows):
        df = pd.DataFrame([r["features"] for r in rows])
        for c in CATEGORICAL:
            df[c] = df[c].astype("category")
        return df[FEATURES]

    Xtr, Xte = frame(train), frame(test)
    ytr = np.array([r["label"] == "MALICIOUS" for r in train])
    yte = np.array([r["label"] == "MALICIOUS" for r in test])
    mcs = max(1, min(20, len(train) // 20))
    verdict = lgb.LGBMClassifier(
        n_estimators=300,
        num_leaves=31,
        min_child_samples=mcs,
        random_state=42,
        verbose=-1,
    )
    verdict.fit(Xtr, ytr, categorical_feature=CATEGORICAL)
    pred = verdict.predict(Xte).astype(bool)
    tp = int((pred & yte).sum())
    fp = int((pred & ~yte).sum())
    fn = int((~pred & yte).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0

    mtr = [r for r in train if r["label"] == "MALICIOUS" and r.get("mitre")]
    mte = [r for r in test if r["label"] == "MALICIOUS" and r.get("mitre")]
    mitre_acc = None
    if len(set(r["mitre"] for r in mtr)) >= 2 and mte:
        clf = lgb.LGBMClassifier(
            n_estimators=300,
            num_leaves=31,
            min_child_samples=mcs,
            random_state=42,
            verbose=-1,
        )
        clf.fit(frame(mtr), [r["mitre"] for r in mtr], categorical_feature=CATEGORICAL)
        preds = clf.predict(frame(mte))
        mitre_acc = round(float(np.mean([p == r["mitre"] for p, r in zip(preds, mte)])), 3)

    return {
        "n_test": len(test),
        "verdict_precision": round(prec, 3),
        "verdict_recall": round(rec, 3),
        "verdict_f1": round(f1, 3),
        "mitre_accuracy": mitre_acc,
        "mitre_n": len(mte),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic-windows", default="data/windows_cic_escalated.jsonl")
    ap.add_argument("--unsw-windows", default="data/windows_unsw/unsw_1.jsonl")
    ap.add_argument("--val-eval", default="data/sft_cic/val_eval.jsonl", help="held-out chat JSONL evaluation split")
    ap.add_argument("--cap", type=int, default=120)
    ap.add_argument("--out", default="reports/ablation_llm_vs_tree.json")
    a = ap.parse_args()

    cic = _load(a.cic_windows)
    cic_train = [w for w in cic if w.get("run_id") in CIC_TRAIN_RUNS]

    wed_by_text = {w["serialized_text"]: w for w in cic if w.get("run_id") == CIC_TEST_RUN}
    val_rows = _load(a.val_eval)
    test = []
    for ex in val_rows:
        rec = wed_by_text.get(ex["messages"][1]["content"])
        if rec:
            test.append(rec)
    coverage = f"{len(test)}/{len(val_rows)}"

    regimes = {"cic_only": cic_train}
    unsw_path = Path(a.unsw_windows)
    if unsw_path.exists():
        regimes["balanced_cic_unsw"] = _balanced(cic_train + _load(a.unsw_windows), a.cap, 42)

    results = {name: _fit_eval(train, test) for name, train in regimes.items()}
    out = {
        "test_windows": len(test),
        "val_eval_coverage": coverage,
        "test_technique_mix": dict(Counter(r.get("mitre") for r in test if r["label"] == "MALICIOUS")),
        "tree": results,
        "llm_reference": {
            "cic_only_SFT_e3": {"verdict_f1": 0.986, "mitre_accuracy": 0.127, "evidence_f1": 0.888},
            "balanced_cic_unsw": {"verdict_f1": 0.91, "mitre_accuracy": 0.84, "evidence_f1": 0.96},
        },
        "note": "Window-level LightGBM does not produce per-flow evidence_f1.",
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
