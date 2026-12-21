"""Stage-2 evaluation metrics over (completion, gold) prediction dicts."""

from __future__ import annotations

from .verifiers import evidence_f1, parse


def evaluate(preds: list[dict]) -> dict:
    """Compute schema validity, verdict, evidence F1, MITRE accuracy, and flow-hallucination metrics.

    Two MITRE figures: ``mitre_accuracy`` is over detected (true-positive) windows (attribution
    given detection); ``mitre_accuracy_overall`` is over every malicious window that carries a
    technique, so missed detections count as misses and Generic/unlabeled windows are excluded.

    Each item in preds must contain: completion (str), gold ({verdict, mitre_technique,
    evidence_flows}), and n_flows (int). Unparseable completions are counted as BENIGN.
    """
    n = len(preds)
    valid = 0
    tp = fp = fn = tn = 0
    ev_f1s: list[float] = []
    mitre_hits = mitre_total = mitre_gold = mitre_hits_gold = 0
    halluc = 0

    for p in preds:
        gold = p["gold"]
        gold_mal = gold["verdict"] == "MALICIOUS"
        if gold_mal and gold.get("mitre_technique"):
            mitre_gold += 1  # denominator for end-to-end MITRE accuracy (missed detections count as misses)
        v = parse(p["completion"])
        if v is None:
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
            correct = int(v.mitre_technique == gold.get("mitre_technique"))
            mitre_hits += correct
            if gold.get("mitre_technique"):  # correct attribution on a window that has a technique
                mitre_hits_gold += correct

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
        "mitre_accuracy_overall": mitre_hits_gold / mitre_gold if mitre_gold else None,
        "hallucination_rate": halluc / valid if valid else None,
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }
