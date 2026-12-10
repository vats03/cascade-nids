"""Build dashboard/demo_events.json from an end-to-end cascade run (model/cascade.py output)
so the hosted Streamlit app shows real recorded detections with no backend.

Each event carries the real cascade decision: Stage-1 probability and gate override, the
final verdict, and, for escalated windows, the Stage-2 LLM verdict JSON (technique, severity,
evidence flows, reasoning). Serialized window text and OWASP/CVE come from the source windows.
Timeline comes from each window's start time, so the app's replay streams them in order.
"""
from __future__ import annotations

import argparse
import glob
import json
from datetime import datetime, timezone
from pathlib import Path

# measured per-tier latency (RESULTS.md P13): microsecond gate, seconds for the LLM
_STAGE1_MS = 0.6
_STAGE2_MS = 4300.0


def _iso(start_ts) -> str:
    try:
        return datetime.fromtimestamp(int(start_ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError, OSError):
        return "1970-01-01T00:00:00Z"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cascade", required=True, help="cascade.py output jsonl")
    ap.add_argument("--windows", required=True, help="source windows jsonl (serialized_text, taxonomy)")
    ap.add_argument("--out", default="dashboard/demo_events.json")
    a = ap.parse_args()

    win = {}
    for p in sorted(glob.glob(a.windows)):
        for l in Path(p).read_text().splitlines():
            if l.strip():
                r = json.loads(l)
                win[r["window_id"]] = r

    cascade = [json.loads(l) for l in Path(a.cascade).read_text().splitlines() if l.strip()]
    events = to_events(cascade, win)

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(events, indent=0))
    mal = sum(e["verdict"] == "MALICIOUS" for e in events)
    esc = sum(e["decided_by"] == "STAGE2" for e in events)
    print(json.dumps({"events": len(events), "escalated": esc, "malicious": mal, "out": a.out}))


def to_events(cascade: list[dict], win: dict[str, dict]) -> list[dict]:
    """Convert cascade records (+ source windows for serialized_text/taxonomy) into dashboard
    events, ordered by window start so the app's replay streams them in time order."""
    events = []
    for r in sorted(cascade, key=lambda r: r.get("start_ts", 0)):
        w = win.get(r["window_id"], {})
        tax = w.get("taxonomy", {})
        stage2 = r.get("stage2")
        escalated = r["decided_by"] == "stage2_llm"
        verdict = r["final_verdict"]
        events.append({
            "alert_id": r["window_id"], "window_id": r["window_id"],
            "detected_at_utc": _iso(r.get("start_ts")),
            "window_start_utc": _iso(r.get("start_ts")),
            "host_ip": r["host"], "n_flows": r.get("n_flows"),
            "verdict": verdict,
            "severity": r.get("severity") or ("HIGH" if verdict == "MALICIOUS" else "LOW"),
            "attack_tier": r.get("attack_tier"),
            "mitre_technique_id": r.get("final_mitre"),
            "owasp_web": tax.get("owasp_web", []), "cve": tax.get("cve", []),
            "decided_by": "STAGE2" if escalated else "STAGE1",
            "stage1_prob": r.get("stage1_prob"), "override_name": r.get("stage1_override"),
            "stage2_json": json.dumps(stage2) if stage2 else None,
            "suricata_signatures": (r.get("suricata") or {}).get("signatures", {}),
            "mitigation_action": "SIMULATED_ALERT" if verdict == "MALICIOUS" else
                                 ("ESCALATED_PENDING" if verdict.startswith("ESCALATED") else "ALLOW"),
            "latency_ms": round(_STAGE1_MS + (_STAGE2_MS if escalated else 0.0), 1),
            "evidence_flows": r.get("evidence_flows", []),
            "serialized_text": w.get("serialized_text", ""),
        })
    return events


if __name__ == "__main__":
    main()
