"""Tier 1: train LightGBM, calibrate, pick gate thresholds, evaluate.

Splits are by lab run (never random flow/window splits). With >=4 runs the last three
become threshold/calibration/held-out-test and the rest train; with fewer runs it falls
back to a seeded window-level split and says so. Calibration uses FrozenEstimator
(cv="prefit" was removed in scikit-learn 1.8). Thresholds are chosen on a split that is
NOT the calibration split.
"""
from __future__ import annotations

import argparse
import glob
import json
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import average_precision_score, roc_curve

from pipeline.features import CATEGORICAL, FEATURES
from model.stage1.gate import Thresholds, route


class Stage1Model:
    """LightGBM plus a prefit isotonic calibrator fitted on a held-out split.

    Replaces CalibratedClassifierCV: it cross-validates even with FrozenEstimator,
    which breaks on small calibration splits. Isotonic is monotonic, so ranking (and
    thus PR-AUC/ROC) is preserved; only the probability values are calibrated."""

    def __init__(self, model, iso):
        self.model = model
        self.iso = iso

    def raw(self, X):
        return self.model.predict_proba(X)[:, 1]

    def predict_proba(self, X):
        p = np.clip(self.iso.predict(self.raw(X)), 0.0, 1.0)
        return np.column_stack([1.0 - p, p])


def load_windows(windows_glob: str) -> pd.DataFrame:
    rows = []
    for path in sorted(glob.glob(windows_glob)):
        for line in Path(path).read_text().splitlines():
            if not line.strip():
                continue
            w = json.loads(line)
            rec = dict(w["features"])
            rec["label"] = 1 if w["label"] == "MALICIOUS" else 0
            rec["run_id"] = w.get("run_id", Path(path).stem)
            rows.append(rec)
    df = pd.DataFrame(rows)
    for c in CATEGORICAL:
        df[c] = df[c].astype("category")
    return df


def _four_way(shuffled: pd.DataFrame) -> tuple:
    n = len(shuffled)
    a, b, c = int(n * 0.6), int(n * 0.75), int(n * 0.9)
    return shuffled[:a], shuffled[a:b], shuffled[b:c], shuffled[c:]


def split_stratified(df: pd.DataFrame, seed: int) -> dict[str, pd.DataFrame]:
    """Random window split stratified by label, so every part has positives and all
    attack types appear in train and test. This is the standard (optimistic) CIC split:
    it measures in-distribution detection of KNOWN attack types, and shares windows from
    the same days across train/test, so treat it as a ceiling, not a generalization test."""
    pos = df[df["label"] == 1].sample(frac=1.0, random_state=seed).reset_index(drop=True)
    neg = df[df["label"] == 0].sample(frac=1.0, random_state=seed).reset_index(drop=True)
    parts = list(zip(_four_way(pos), _four_way(neg)))
    keys = ["train", "calib", "thresh", "test"]
    out = {k: pd.concat([p, n]).sample(frac=1.0, random_state=seed) for k, (p, n) in zip(keys, parts)}
    out["mode"] = "stratified window split (in-distribution; optimistic, shares days across train/test)"
    return out


def split_by_run(df: pd.DataFrame, seed: int) -> dict[str, pd.DataFrame]:
    runs = sorted(df["run_id"].unique())
    if len(runs) >= 4:
        test, thresh, calib = runs[-1], runs[-2], runs[-3]
        train = runs[:-3]
        sel = lambda rs: df[df["run_id"].isin(rs if isinstance(rs, list) else [rs])]
        return {"train": sel(train), "calib": sel(calib), "thresh": sel(thresh),
                "test": sel(test), "mode": f"run-level cross-day (train={train}, calib={calib}, "
                f"thresh={thresh}, test={test})"}
    shuffled = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    tr, ca, th, te = _four_way(shuffled)
    return {"train": tr, "calib": ca, "thresh": th, "test": te,
            "mode": f"WARNING window-level split ({len(runs)} run(s); need >=4 for run-level)"}


def split(df: pd.DataFrame, seed: int, mode: str) -> dict[str, pd.DataFrame]:
    return split_stratified(df, seed) if mode == "stratified" else split_by_run(df, seed)


def recall_at_fpr(y, p, target_fpr=0.01) -> float:
    fpr, tpr, _ = roc_curve(y, p)
    ok = fpr <= target_fpr
    return float(tpr[ok].max()) if ok.any() else 0.0


def choose_tau_low(benign_probs: np.ndarray, clear_fraction: float, cfg: dict) -> Thresholds:
    """Clear the confidently-benign bulk: tau_low is the clear_fraction-quantile of the
    calibrated probability over BENIGN threshold-split windows, so ~clear_fraction of
    benign traffic is cleared and the rest (low-confidence benign) plus everything more
    suspicious is escalated to the LLM. Capped at 0.5 so clearly-malicious windows are
    never cleared."""
    if len(benign_probs):
        lo = min(0.5, float(np.quantile(benign_probs, clear_fraction)))
    else:
        lo = 0.2
    h = cfg.get("gate", {}).get("heuristics", {})
    return Thresholds(tau_low=lo,
                      dns_max_entropy=h.get("dns_max_entropy", 3.8),
                      iat_cv_max=h.get("iat_cv_max", 0.2),
                      min_beacon_flows=h.get("min_beacon_flows", 4))


def train(windows_glob: str, out_dir: str, cfg: dict, split_mode: str = "run") -> dict:
    seed = cfg.get("seed", 42)
    df = load_windows(windows_glob)
    if df["label"].nunique() < 2:
        raise SystemExit("need both BENIGN and MALICIOUS windows to train")
    sp = split(df, seed, split_mode)

    lp = cfg.get("lightgbm", {})
    # Clamp min_child_samples so a small training set can still split (otherwise the
    # tree stays a stump and the model predicts a constant). Scales up to the configured
    # value once there is enough data.
    n_train = len(sp["train"])
    min_child = min(lp.get("min_child_samples", 50), max(5, n_train // 10))
    model = lgb.LGBMClassifier(
        objective="binary", n_estimators=200, learning_rate=0.05,
        max_depth=lp.get("max_depth", 6), num_leaves=lp.get("num_leaves", 31),
        min_child_samples=min_child,
        reg_lambda=lp.get("reg_lambda", 1.0), random_state=seed,
        deterministic=True, n_jobs=1, verbose=-1)
    model.fit(sp["train"][FEATURES], sp["train"]["label"], categorical_feature=CATEGORICAL)

    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    raw_calib = model.predict_proba(sp["calib"][FEATURES])[:, 1]
    iso.fit(raw_calib, sp["calib"]["label"].to_numpy())
    calibrated = Stage1Model(model, iso)

    clear_fraction = float(cfg.get("gate", {}).get("benign_clear_fraction", 0.85))
    thr = sp["thresh"]
    p_thr = calibrated.predict_proba(thr[FEATURES])[:, 1]
    benign_probs = p_thr[thr["label"].to_numpy() == 0]
    taus = choose_tau_low(benign_probs, clear_fraction, cfg)

    test = sp["test"]
    p_test = calibrated.predict_proba(test[FEATURES])[:, 1]
    y_test = test["label"].to_numpy()

    escalated = miss = benign_cleared = 0
    for prob, (_, row) in zip(p_test, test.iterrows()):
        d, _ = route(float(prob), row[FEATURES].to_dict(), taus)
        escalated += d == "ESCALATE"
        if row["label"] == 1 and d == "BENIGN":
            miss += 1
        if row["label"] == 0 and d == "BENIGN":
            benign_cleared += 1
    n_test = len(test)
    n_mal = int(y_test.sum())
    n_ben = n_test - n_mal

    metrics = {
        "split_mode": sp["mode"],
        "n_windows": int(len(df)),
        "n_test": n_test,
        "n_test_malicious": n_mal,
        "pr_auc": float(average_precision_score(y_test, p_test)) if n_mal else None,
        "recall_at_1pct_fpr": recall_at_fpr(y_test, p_test) if 0 < n_mal < n_test else None,
        "escalation_rate": escalated / n_test if n_test else None,
        "gate_miss_rate": miss / n_mal if n_mal else None,      # malicious wrongly cleared
        "benign_clear_rate": benign_cleared / n_ben if n_ben else None,  # benign handled by Stage 1
        "tau_low": taus.tau_low,
    }

    out = Path(out_dir)
    (out / "models").mkdir(parents=True, exist_ok=True)
    (out / "reports").mkdir(parents=True, exist_ok=True)
    joblib.dump(calibrated, out / "models" / "stage1.joblib")
    (out / "models" / "thresholds.json").write_text(json.dumps(vars(taus), indent=2))
    (out / "reports" / "stage1_metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--windows", default="data/windows/*.jsonl")
    p.add_argument("--out", default=".")
    p.add_argument("--config", default="configs/default.json")
    p.add_argument("--split", choices=["run", "stratified"], default="run",
                   help="run = cross-day (generalization); stratified = in-distribution")
    a = p.parse_args()
    cfg = json.loads(Path(a.config).read_text()) if Path(a.config).exists() else {}
    m = train(a.windows, a.out, cfg, split_mode=a.split)
    print(json.dumps(m, indent=2))


if __name__ == "__main__":
    main()
