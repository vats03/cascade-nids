"""Sample a technique-stratified set of window records (for a varied dashboard demo)."""
from __future__ import annotations

import argparse
import glob
import json
import random
from collections import Counter, defaultdict
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--windows", default="data/windows_cic_escalated.jsonl")
    ap.add_argument("--out", required=True)
    ap.add_argument("--per-technique", type=int, default=5)
    ap.add_argument("--benign", type=int, default=55)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    rng = random.Random(a.seed)

    rows = [json.loads(l) for p in sorted(glob.glob(a.windows))
            for l in Path(p).read_text().splitlines() if l.strip()]
    by_tech: dict[str, list] = defaultdict(list)
    benign = []
    for r in rows:
        if r.get("label") == "MALICIOUS":
            by_tech[r.get("mitre") or "unmapped"].append(r)
        else:
            benign.append(r)

    out = []
    for rs in by_tech.values():
        rng.shuffle(rs)
        out += rs[: a.per_technique]
    rng.shuffle(benign)
    out += benign[: a.benign]
    rng.shuffle(out)

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as f:
        for r in out:
            f.write(json.dumps(r) + "\n")
    mix = Counter(r.get("mitre") if r["label"] == "MALICIOUS" else "BENIGN" for r in out)
    print(json.dumps({"out": a.out, "total": len(out), "mix": dict(mix)}))


if __name__ == "__main__":
    main()
