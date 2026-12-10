"""End-to-end detector: PCAP (or pre-built windows) through all tiers, emitting one verdict
per window.

  Tier 0  Suricata ET-Open signatures (optional enrichment)
  Tier 1  calibrated LightGBM + gate: clears the confidently-benign bulk, escalates the rest
  Tier 2  fine-tuned Inkling-2-Mini: verdict + MITRE + evidence flows on escalated windows

Only escalated windows reach the LLM; cleared windows get a BENIGN verdict from the gate.
Header/metadata only: every tier reads flow headers and observable metadata (Zeek conn/dns/
ssl: protocols, ports, byte/packet counts, states, durations, sanitized SNI/DNS), never
packet payload, so it runs on encrypted traffic the same way.

Offline-testable: pass --windows to skip Zeek, and --no-stage2 to route without the LLM
(no Tinker account needed). With --pcap, Zeek runs locally; Stage 2 uses a Tinker sampler.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from model.stage1.gate import Thresholds, route
from pipeline.features import CATEGORICAL, FEATURES

_THR_KEYS = ("tau_low", "dns_max_entropy", "iat_cv_max", "min_beacon_flows", "tau_high")


def build_unlabeled_windows(pcap: str, internal_cidrs: list[str],
                            zeek_dir: str | None = None) -> list[dict]:
    """PCAP -> Zeek -> per-host 60s windows with features + serialized text (no labels)."""
    from pipeline.features import compute_features
    from pipeline.loader import load_flows
    from pipeline.serialize import serialize_window
    from pipeline.windowing import make_windows
    from pipeline.zeek_runner import run_zeek

    zdir = Path(zeek_dir) if zeek_dir else run_zeek(Path(pcap), Path("data/zeek") / Path(pcap).stem)
    flows = load_flows(zdir)
    windows = make_windows(flows, internal_cidrs, pcap=Path(pcap).name)
    out = []
    for w in windows:
        text, _forensics = serialize_window(w, internal_cidrs)
        out.append({"window_id": w["window_id"], "host": w["host"], "start_ts": w["start_ts"],
                    "features": compute_features(w["flows"]), "serialized_text": text,
                    "n_flows": len(w["flows"])})
    return out


def stage1_route(windows: list[dict], model_path: str, thresholds_path: str) -> list[dict]:
    """Score each window with the calibrated model and apply the gate (adds stage1_prob /
    stage1_decision / stage1_override in place)."""
    import joblib
    import pandas as pd

    from model.stage1.calibrated import Stage1Model  # noqa: F401  (registers for unpickle)
    model = joblib.load(model_path)
    taus = Thresholds(**{k: v for k, v in json.loads(Path(thresholds_path).read_text()).items()
                         if k in _THR_KEYS})
    df = pd.DataFrame([w["features"] for w in windows])
    for c in CATEGORICAL:
        df[c] = df[c].astype("category")
    probs = model.predict_proba(df[FEATURES])[:, 1]
    for w, p in zip(windows, probs):
        decision, override = route(float(p), w["features"], taus)
        w["stage1_prob"] = float(p)
        w["stage1_decision"] = decision
        w["stage1_override"] = override
    return windows


def _enrich_suricata(windows: list[dict], pcap: str, internal_cidrs: list[str]) -> None:
    from pipeline.suricata_runner import enrich_windows, parse_alerts, run_suricata, windowize_alerts
    import tempfile
    eve = run_suricata(pcap, tempfile.mkdtemp(prefix="suri_"))
    enrich_windows(windows, windowize_alerts(parse_alerts(str(eve)), internal_cidrs))


def run_cascade(windows: list[dict], stage1_model: str, thresholds: str,
                stage2_sampler: str | None, run_stage2: bool,
                temperature: float = 0.0, max_tokens: int = 700) -> list[dict]:
    stage1_route(windows, stage1_model, thresholds)
    escalated = [w for w in windows if w["stage1_decision"] == "ESCALATE"]

    verdicts: dict[str, dict] = {}
    if run_stage2 and escalated:
        from model.stage2.infer import infer_texts, load_sampler
        sampler = load_sampler(sampler_path=stage2_sampler)
        res = infer_texts([w["serialized_text"] for w in escalated], sampler,
                          temperature=temperature, max_tokens=max_tokens)
        for w, r in zip(escalated, res):
            verdicts[w["window_id"]] = r

    return assemble_results(windows, verdicts, run_stage2)


def assemble_results(windows: list[dict], verdicts: dict[str, dict], run_stage2: bool) -> list[dict]:
    """Combine per-window gate decisions and Stage-2 verdicts into final records. A cleared
    window is BENIGN by the gate; an escalated window takes the LLM's verdict, or stays
    ESCALATED when the LLM was skipped / its output did not parse."""
    results = []
    for w in windows:
        r = {"window_id": w["window_id"], "host": w["host"], "start_ts": w["start_ts"],
             "n_flows": w.get("n_flows"), "stage1_prob": round(w["stage1_prob"], 4),
             "stage1_decision": w["stage1_decision"], "stage1_override": w["stage1_override"]}
        if "suricata" in w:
            r["suricata"] = w["suricata"]
        if w["stage1_decision"] == "BENIGN":
            r.update(final_verdict="BENIGN", final_mitre=None, evidence_flows=[],
                     decided_by="stage1_gate")
        else:
            v = verdicts.get(w["window_id"], {}).get("verdict")
            if v is not None:
                r.update(final_verdict=v["verdict"], final_mitre=v.get("mitre_technique"),
                         evidence_flows=v.get("evidence_flows", []),
                         severity=v.get("severity"), decided_by="stage2_llm",
                         attack_tier=v.get("attack_tier"), stage2=v)
            else:
                r.update(final_verdict="ESCALATED" if not run_stage2 else "ESCALATED_PARSE_FAIL",
                         final_mitre=None, evidence_flows=[],
                         decided_by="stage1_gate" if not run_stage2 else "stage2_llm")
        results.append(r)
    return results


def main() -> None:
    p = argparse.ArgumentParser()
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--pcap", help="run Zeek on this PCAP to build windows")
    src.add_argument("--windows", help="pre-built windows jsonl (skip Zeek)")
    p.add_argument("--internal-net", action="append", default=None,
                   help="internal CIDR(s); repeatable. Required with --pcap")
    p.add_argument("--zeek-dir", default=None, help="existing Zeek logs (skip running Zeek)")
    p.add_argument("--suricata", action="store_true", help="Tier-0 Suricata enrichment (--pcap)")
    p.add_argument("--stage1-model", default="cic_strat/models/stage1.joblib",
                   help="Stage-1 model (cic_strat matches the escalated set Stage 2 trained on)")
    p.add_argument("--thresholds", default="cic_strat/models/thresholds.json")
    p.add_argument("--stage2-sampler", default=None, help="Tinker sampler path")
    p.add_argument("--stage2-done", default=None,
                   help="read the sampler path from this sft/grpo _done.json")
    p.add_argument("--no-stage2", action="store_true", help="route only; skip the LLM")
    p.add_argument("--out", default="reports/cascade.jsonl")
    p.add_argument("--temperature", type=float, default=0.0)
    p.add_argument("--max-tokens", type=int, default=700)
    a = p.parse_args()

    cidrs = [c.strip() for c in (a.internal_net or [])] or ["0.0.0.0/0"]
    if a.windows:
        windows = [json.loads(l) for l in Path(a.windows).read_text().splitlines() if l.strip()]
    else:
        windows = build_unlabeled_windows(a.pcap, cidrs, a.zeek_dir)
        if a.suricata:
            _enrich_suricata(windows, a.pcap, cidrs)

    sampler = a.stage2_sampler
    if sampler is None and a.stage2_done:
        sampler = json.loads(Path(a.stage2_done).read_text()).get("sampler_path")

    results = run_cascade(windows, a.stage1_model, a.thresholds, sampler,
                          run_stage2=not a.no_stage2,
                          temperature=a.temperature, max_tokens=a.max_tokens)

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as fh:
        for r in results:
            fh.write(json.dumps(r) + "\n")

    n = len(results)
    cleared = sum(1 for r in results if r["decided_by"] == "stage1_gate" and r["final_verdict"] == "BENIGN")
    escalated = sum(1 for r in results if r["stage1_decision"] == "ESCALATE")
    malicious = sum(1 for r in results if r["final_verdict"] == "MALICIOUS")
    print(json.dumps({"windows": n, "stage1_cleared_benign": cleared,
                      "escalated_to_llm": escalated, "final_malicious": malicious,
                      "clear_rate": round(cleared / n, 3) if n else 0.0, "out": a.out}))


if __name__ == "__main__":
    main()
