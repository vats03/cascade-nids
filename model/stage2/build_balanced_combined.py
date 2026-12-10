"""Build a TECHNIQUE-BALANCED CIC+UNSW SFT set. Majority-class collapse (P11) came from
UNSW's malicious windows being ~65% Exploits (T1190); training then defaults to T1190. Here
every MITRE technique is capped to the same count across both datasets, so no class
dominates. UNSW eval windows are excluded (matched by serialized user text) for a
leakage-free cross-dataset test.
"""
from __future__ import annotations

import argparse
import json
import random
from collections import Counter, defaultdict
from pathlib import Path


def _load(path: str) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def _user(ex: dict) -> str:
    return ex["messages"][1]["content"]


def _gold(ex: dict) -> dict:
    return json.loads(ex["messages"][2]["content"])


def build(cic: str, unsw: str, exclude: str, out: str,
          cap: int = 120, benign_total: int = 400, seed: int = 42) -> dict:
    rng = random.Random(seed)
    excl = {_user(e) for e in _load(exclude)}
    cic_rows = _load(cic)
    unsw_rows = [r for r in _load(unsw) if _user(r) not in excl]   # leakage-free

    mal_by_tech: dict[str, list[dict]] = defaultdict(list)
    benign: list[dict] = []
    for ex in cic_rows + unsw_rows:
        g = _gold(ex)
        if g["verdict"] == "MALICIOUS":
            mal_by_tech[g.get("mitre_technique") or "unmapped"].append(ex)
        else:
            benign.append(ex)

    combined: list[dict] = []
    per_tech: dict[str, int] = {}
    for tech, rows in mal_by_tech.items():
        rng.shuffle(rows)
        combined += rows[:cap]
        per_tech[tech] = len(rows[:cap])
    rng.shuffle(benign)
    combined += benign[:benign_total]
    rng.shuffle(combined)

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as f:
        for r in combined:
            f.write(json.dumps(r) + "\n")
    summary = {"out": out, "total": len(combined),
               "benign": min(len(benign), benign_total),
               "malicious_by_technique": dict(sorted(per_tech.items(),
                                                     key=lambda kv: -kv[1]))}
    print(json.dumps(summary))
    return summary


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic", required=True)
    ap.add_argument("--unsw", required=True)
    ap.add_argument("--exclude", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cap", type=int, default=120, help="max malicious windows per technique")
    ap.add_argument("--benign", type=int, default=400, help="total benign windows")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    build(a.cic, a.unsw, a.exclude, a.out, a.cap, a.benign, a.seed)


if __name__ == "__main__":
    main()
