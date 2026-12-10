"""Build a balanced, technique-stratified eval subset from a chat JSONL (build_sft_data
output). Used to evaluate MITRE attribution across techniques with a bounded sample."""
from __future__ import annotations

import argparse
import json
import random
from collections import Counter, defaultdict
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True, help="chat jsonl (system,user,assistant)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--per-technique", type=int, default=30)
    ap.add_argument("--benign", type=int, default=30)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()

    rows = [json.loads(l) for l in Path(a.inp).read_text().splitlines() if l.strip()]
    by_tech: dict[str | None, list] = defaultdict(list)
    benign: list = []
    for r in rows:
        gold = json.loads(r["messages"][2]["content"])
        if gold["verdict"] == "MALICIOUS":
            by_tech[gold.get("mitre_technique")].append(r)
        else:
            benign.append(r)

    rng = random.Random(a.seed)
    sub: list = []
    for _tech, rs in by_tech.items():
        rng.shuffle(rs)
        sub += rs[: a.per_technique]
    rng.shuffle(benign)
    sub += benign[: a.benign]
    rng.shuffle(sub)

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as f:
        for r in sub:
            f.write(json.dumps(r) + "\n")

    def _k(r):
        g = json.loads(r["messages"][2]["content"])
        return g.get("mitre_technique") if g["verdict"] == "MALICIOUS" else "BENIGN"
    print(json.dumps({"size": len(sub), "by": dict(Counter(_k(r) for r in sub))}))


if __name__ == "__main__":
    main()
