"""Stage-2 metrics: confusion, evidence F1, MITRE accuracy, JSON validity, hallucination."""
from model.stage2.metrics import evaluate


def _mal(flows, mitre="T1071.001"):
    return ('{"verdict":"MALICIOUS","severity":"HIGH","attack_tier":"MULTI_STAGE_C2",'
            f'"mitre_technique":"{mitre}","evidence_flows":{flows},"reasoning":"x"}}')


BENIGN = '{"verdict":"BENIGN","severity":"LOW","attack_tier":"NONE","mitre_technique":null,"evidence_flows":[],"reasoning":"x"}'


def test_metrics_basic():
    preds = [
        # correct malicious, perfect evidence + MITRE
        {"completion": _mal("[2,3]"), "gold": {"verdict": "MALICIOUS", "mitre_technique": "T1071.001",
         "evidence_flows": [2, 3]}, "n_flows": 10},
        # correct benign
        {"completion": BENIGN, "gold": {"verdict": "BENIGN", "mitre_technique": None,
         "evidence_flows": []}, "n_flows": 8},
        # false negative (said benign, was malicious)
        {"completion": BENIGN, "gold": {"verdict": "MALICIOUS", "mitre_technique": "T1041",
         "evidence_flows": [5]}, "n_flows": 9},
        # malicious but wrong MITRE + hallucinated flow 99
        {"completion": _mal("[99]", "T1595"), "gold": {"verdict": "MALICIOUS",
         "mitre_technique": "T1041", "evidence_flows": [5]}, "n_flows": 10},
        # unparseable
        {"completion": "not json", "gold": {"verdict": "MALICIOUS", "mitre_technique": "T1041",
         "evidence_flows": [5]}, "n_flows": 10},
    ]
    m = evaluate(preds)
    assert m["n"] == 5
    assert m["json_valid_rate"] == 4 / 5
    c = m["confusion"]
    assert c["tp"] == 2 and c["tn"] == 1 and c["fn"] == 2 and c["fp"] == 0
    assert m["hallucination_rate"] == 1 / 4            # one of 4 valid cited flow 99
    assert m["mitre_accuracy"] == 1 / 2                # 2 pred+gold malicious; 1 correct mitre
    assert 0.0 <= m["evidence_f1_mean"] <= 1.0
