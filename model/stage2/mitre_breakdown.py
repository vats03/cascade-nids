"""Break down MITRE-technique accuracy by gold technique from a dumped preds file
(evaluate_live.py --dump-preds), and contrast techniques the model saw in training
(--seen) against unseen ones. This substantiates whether the low cross-day MITRE number
is a coverage effect: seen techniques should attribute well, unseen ones should not.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from model.stage2.verifiers import parse


def breakdown(preds: list[dict], seen: set[str]) -> dict:
    per: dict[str, list[int]] = defaultdict(lambda: [0, 0])      # tech -> [correct, total]
    verd: dict[str, list[int]] = defaultdict(lambda: [0, 0])     # tech -> [recalled, total]
    for p in preds:
        g = p.get("gold", {})
        if g.get("verdict") != "MALICIOUS":
            continue
        gt = g.get("mitre_technique")
        v = parse(p.get("completion", ""))
        per[gt][1] += 1
        if v and v.mitre_technique == gt:
            per[gt][0] += 1
        verd[gt][1] += 1
        if v and v.verdict == "MALICIOUS":
            verd[gt][0] += 1
    rows, agg = [], {"seen": [0, 0], "unseen": [0, 0]}
    for t, (c, n) in sorted(per.items(), key=lambda x: -x[1][1]):
        is_seen = t in seen
        rows.append({"technique": t, "seen": is_seen, "mitre_acc": round(c / n, 3),
                     "verdict_recall": round(verd[t][0] / verd[t][1], 3), "n": n})
        key = "seen" if is_seen else "unseen"
        agg[key][0] += c
        agg[key][1] += n
    return {"rows": rows,
            "seen_mitre_acc": round(agg["seen"][0] / max(1, agg["seen"][1]), 3),
            "seen_n": agg["seen"][1],
            "unseen_mitre_acc": round(agg["unseen"][0] / max(1, agg["unseen"][1]), 3),
            "unseen_n": agg["unseen"][1]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--preds", required=True, help="json dumped by evaluate_live --dump-preds")
    ap.add_argument("--seen", required=True,
                    help="comma-separated MITRE technique ids present in the model's training")
    a = ap.parse_args()
    preds = json.loads(Path(a.preds).read_text())
    seen = {s.strip() for s in a.seen.split(",") if s.strip()}
    out = breakdown(preds, seen)
    for r in out["rows"]:
        print(f"  {r['technique']:12s} seen={str(r['seen']):5s} "
              f"mitre_acc={r['mitre_acc']:.3f} verdict_recall={r['verdict_recall']:.3f} n={r['n']}")
    print(f"\nSEEN   techniques: MITRE acc {out['seen_mitre_acc']:.3f}  (n={out['seen_n']})")
    print(f"UNSEEN techniques: MITRE acc {out['unseen_mitre_acc']:.3f}  (n={out['unseen_n']})")


if __name__ == "__main__":
    main()
