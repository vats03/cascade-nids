"""Measured per-tier latency for the cascade. Honest about what each tier costs:

  Tier 1 (LightGBM gate)  microseconds per window  -- the fast path for the benign bulk
  Tier 0 (Suricata)       per-packet, from offline PCAP throughput
  Tier 2 (LLM)            seconds per window        -- a network round-trip to a hosted model

The point the cascade makes: the microsecond gate clears most windows, so the slow LLM only
runs on the escalated tail. All numbers are wall-clock on this machine, labelled as such; no
live-tap or line-rate claim.
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path


def bench_stage1(windows_path: str, model_path: str, repeats: int) -> dict:
    import joblib
    import pandas as pd

    from model.stage1.calibrated import Stage1Model  # noqa: F401  (unpickle)
    from pipeline.features import CATEGORICAL, FEATURES

    rows = [json.loads(l) for l in Path(windows_path).read_text().splitlines() if l.strip()]
    df = pd.DataFrame([r["features"] for r in rows])
    for c in CATEGORICAL:
        df[c] = df[c].astype("category")
    X = df[FEATURES]
    model = joblib.load(model_path)

    model.predict_proba(X.iloc[:1])  # warm up
    # per-window latency: predict one window at a time
    singles = []
    for i in range(min(repeats, len(X))):
        one = X.iloc[i:i + 1]
        t = time.perf_counter()
        model.predict_proba(one)
        singles.append((time.perf_counter() - t) * 1e6)  # microseconds
    # batch throughput
    t = time.perf_counter()
    model.predict_proba(X)
    batch_s = time.perf_counter() - t
    return {"n_windows": len(X),
            "per_window_us_p50": round(statistics.median(singles), 1),
            "per_window_us_p95": round(sorted(singles)[int(len(singles) * 0.95)], 1),
            "batch_throughput_windows_per_s": round(len(X) / batch_s)}


def bench_suricata(pcap: str) -> dict:
    from pipeline.suricata_runner import run_suricata
    import tempfile
    out_dir = tempfile.mkdtemp(prefix="suri_bench_")
    t = time.perf_counter()
    eve = run_suricata(pcap, out_dir)
    wall = time.perf_counter() - t
    pkts = 0
    for line in Path(eve).read_text().splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if e.get("event_type") == "stats":
            pkts = e.get("stats", {}).get("decoder", {}).get("pkts", 0)
    res = {"pcap": pcap, "packets": pkts, "wall_s": round(wall, 3)}
    if pkts:
        res["packets_per_s"] = round(pkts / wall)
        res["per_packet_us"] = round(wall / pkts * 1e6, 1)
    return res


def bench_stage2(windows_path: str, sampler_path: str, samples: int) -> dict:
    from model.stage2.infer import infer_texts, load_sampler
    rows = [json.loads(l) for l in Path(windows_path).read_text().splitlines() if l.strip()]
    texts = [r["serialized_text"] for r in rows[:samples]]
    sampler = load_sampler(sampler_path=sampler_path)
    infer_texts(texts[:1], sampler)  # warm up
    lat = []
    for tx in texts:
        t = time.perf_counter()
        infer_texts([tx], sampler)
        lat.append(time.perf_counter() - t)
    return {"samples": len(lat), "per_window_s_mean": round(statistics.mean(lat), 2),
            "per_window_s_p50": round(statistics.median(lat), 2)}


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--windows", default="data/windows_cic/wednesday.jsonl")
    p.add_argument("--stage1-model", default="cic_strat/models/stage1.joblib")
    p.add_argument("--repeats", type=int, default=500, help="single-window Stage-1 timings")
    p.add_argument("--pcap", default="data/pcaps/run_01.pcap", help="for Tier-0 throughput")
    p.add_argument("--stage2-sampler", default=None, help="measure Tier-2 LLM latency too")
    p.add_argument("--stage2-done", default=None, help="read sampler path from a _done.json")
    p.add_argument("--stage2-samples", type=int, default=5)
    p.add_argument("--clear-rate", type=float, default=0.69, help="Stage-1 benign clear rate")
    p.add_argument("--out", default="reports/latency.json")
    a = p.parse_args()

    out: dict = {"tier1_gate": bench_stage1(a.windows, a.stage1_model, a.repeats)}
    if a.pcap and Path(a.pcap).exists():
        out["tier0_suricata"] = bench_suricata(a.pcap)
    sampler = a.stage2_sampler or (json.loads(Path(a.stage2_done).read_text()).get("sampler_path")
                                   if a.stage2_done else None)
    if sampler:
        out["tier2_llm"] = bench_stage2(a.windows, sampler, a.stage2_samples)

    # Cascade: cost per window amortised over the gate (most windows stop at Tier 1).
    t1_us = out["tier1_gate"]["per_window_us_p50"]
    if "tier2_llm" in out:
        t2_us = out["tier2_llm"]["per_window_s_mean"] * 1e6
        amortised = t1_us + (1 - a.clear_rate) * t2_us
        out["cascade"] = {"clear_rate": a.clear_rate,
                          "mean_us_per_window": round(amortised, 1),
                          "note": "Tier-1 on every window; Tier-2 only on the escalated fraction"}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
