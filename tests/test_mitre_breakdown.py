"""Per-technique MITRE breakdown: seen techniques attribute, unseen ones do not, while
verdict recall is counted independently (the coverage-vs-detection contrast)."""
import json

from model.stage2.mitre_breakdown import breakdown
from model.stage2.schema import Verdict


def _pred(verdict, mitre, gold_verdict, gold_mitre):
    comp = Verdict(verdict=verdict, severity="HIGH" if verdict == "MALICIOUS" else "LOW",
                   attack_tier="MULTI_STAGE_C2" if verdict == "MALICIOUS" else "NONE",
                   mitre_technique=mitre, evidence_flows=[1] if verdict == "MALICIOUS" else [],
                   reasoning="r").model_dump_json()
    return {"completion": comp,
            "gold": {"verdict": gold_verdict, "mitre_technique": gold_mitre}, "n_flows": 5}


def test_seen_vs_unseen_breakdown():
    preds = [
        _pred("MALICIOUS", "T1498", "MALICIOUS", "T1498"),   # seen, correct
        _pred("MALICIOUS", "T1498", "MALICIOUS", "T1499"),   # unseen, detected but mis-attributed
        _pred("MALICIOUS", "T1499", "MALICIOUS", "T1499"),   # unseen, (would be correct) -> seen set decides
        {"completion": "{}", "gold": {"verdict": "BENIGN", "mitre_technique": None}, "n_flows": 3},
    ]
    out = breakdown(preds, seen={"T1498"})
    assert out["seen_mitre_acc"] == 1.0 and out["seen_n"] == 1
    # two unseen (T1499) windows: one mis-attributed, one correct -> 0.5
    assert out["unseen_n"] == 2 and out["unseen_mitre_acc"] == 0.5
    # verdict recall counted even where attribution fails
    rows = {r["technique"]: r for r in out["rows"]}
    assert rows["T1499"]["verdict_recall"] == 1.0
    assert rows["T1498"]["seen"] is True and rows["T1499"]["seen"] is False
