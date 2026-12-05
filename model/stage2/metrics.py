"""Stage-2 evaluation metrics. Pure functions over (prediction, gold) pairs so they are
testable without Tinker; the live sampling runner feeds them completions.

Metrics (positive class = MALICIOUS):
- json_valid_rate: fraction of completions that parse into the schema.
- verdict precision/recall/F1/accuracy: on parseable completions.
- evidence_f1: mean F1 of cited vs. true malicious flows, over windows both sides call malicious.
- mitre_accuracy: fraction of those windows whose cited MITRE id matches ground truth.
- hallucination_rate: fraction of completions citing a flow index not present in the window.
"""
from __future__ import annotations

from .verifiers import evidence_f1, parse


def evaluate(preds: list[dict]) -> dict:
    """preds: list of {completion:str, gold:{verdict,mitre_technique,evidence_flows}, n_flows:int}."""
    n = len(preds)
    valid = 0
    tp = fp = fn = tn = 0
    ev_f1s: list[float] = []
    mitre_hits = mitre_total = 0
    halluc = 0

    for p in preds:
        v = parse(p["completion"])
        gold = p["gold"]
        gold_mal = gold["verdict"] == "MALICIOUS"
        if v is None:
            # Unparseable: cannot act. Count as a benign prediction for recall accounting.
            if gold_mal:
                fn += 1
            else:
                tn += 1
            continue
        valid += 1
        pred_mal = v.verdict == "MALICIOUS"
        if pred_mal and gold_mal:
            tp += 1
        elif pred_mal and not gold_mal:
            fp += 1
        elif not pred_mal and gold_mal:
            fn += 1
        else:
            tn += 1
        if v.evidence_flows and any(not (1 <= i <= p["n_flows"]) for i in v.evidence_flows):
            halluc += 1
        if gold_mal and pred_mal:
            ev_f1s.append(evidence_f1(v.evidence_flows, gold.get("evidence_flows", [])))
            mitre_total += 1
            mitre_hits += int(v.mitre_technique == gold.get("mitre_technique"))

    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * prec * rec / (prec + rec)) if prec and rec else (0.0 if (tp + fp + fn) else None)
    return {
        "n": n,
        "json_valid_rate": valid / n if n else None,
        "verdict_precision": prec,
        "verdict_recall": rec,
        "verdict_f1": f1,
        "verdict_accuracy": (tp + tn) / n if n else None,
        "evidence_f1_mean": sum(ev_f1s) / len(ev_f1s) if ev_f1s else None,
        "mitre_accuracy": mitre_hits / mitre_total if mitre_total else None,
        "hallucination_rate": halluc / valid if valid else None,
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }
