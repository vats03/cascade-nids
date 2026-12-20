"""Ablation helper: _balanced caps malicious windows per MITRE technique and keeps benign."""
from scripts.ablation_llm_vs_tree import _balanced


def _w(label, mitre):
    return {"label": label, "mitre": mitre, "features": {}}


def test_balanced_caps_per_technique_keeps_benign():
    windows = ([_w("MALICIOUS", "T1190") for _ in range(30)]
               + [_w("MALICIOUS", "T1499") for _ in range(4)]
               + [_w("BENIGN", None) for _ in range(10)])
    out = _balanced(windows, cap=5, seed=1)
    mal = [w for w in out if w["label"] == "MALICIOUS"]
    ben = [w for w in out if w["label"] == "BENIGN"]
    counts = {}
    for w in mal:
        counts[w["mitre"]] = counts.get(w["mitre"], 0) + 1
    assert counts["T1190"] == 5          # capped from 30
    assert counts["T1499"] == 4          # under cap, kept as-is
    assert len(ben) == 10                # all benign kept
