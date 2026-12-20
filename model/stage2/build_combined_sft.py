"""Build a balanced CIC-2017 + UNSW-NB15 SFT split."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path


def _load(path: str) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def _user_text(ex: dict) -> str:
    return ex["messages"][1]["content"]


def _split(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    mal = [r for r in rows if r.get("label") == "MALICIOUS"]
    ben = [r for r in rows if r.get("label") != "MALICIOUS"]
    return mal, ben


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic", required=True, help="CIC chat JSONL")
    ap.add_argument("--unsw", required=True, help="UNSW chat JSONL")
    ap.add_argument("--exclude", required=True, help="eval JSONL to hold out from UNSW (matched by user prompt text)",)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cic-mal", type=int, default=400)
    ap.add_argument("--cic-ben", type=int, default=400)
    ap.add_argument("--unsw-mal", type=int, default=400)
    ap.add_argument("--unsw-ben", type=int, default=400)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()

    rng = random.Random(a.seed)
    exclude = {_user_text(e) for e in _load(a.exclude)}
    unsw = [r for r in _load(a.unsw) if _user_text(r) not in exclude]
    cic = _load(a.cic)

    def take(rows, n):
        rng.shuffle(rows)
        return rows[:n]

    cm, cb = _split(cic)
    um, ub = _split(unsw)
    combined = (
        take(cm, a.cic_mal)
        + take(cb, a.cic_ben)
        + take(um, a.unsw_mal)
        + take(ub, a.unsw_ben)
    )
    rng.shuffle(combined)

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as f:
        for r in combined:
            f.write(json.dumps(r) + "\n")
    print(json.dumps({
        "out": a.out,
        "total": len(combined),
        "cic_mal": min(len(cm), a.cic_mal),
        "cic_ben": min(len(cb), a.cic_ben),
        "unsw_mal": min(len(um), a.unsw_mal),
        "unsw_ben": min(len(ub), a.unsw_ben),
        "unsw_pool_after_exclude": len(unsw),
    }))


if __name__ == "__main__":
    main()
