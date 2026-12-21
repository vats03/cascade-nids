"""Generate run-split SFT chat JSONL files from labeled windows."""

from __future__ import annotations

import argparse
import glob
import json
from pathlib import Path

SYSTEM = (
    "You are a network-triage analyst. You are given one session window of flow metadata "
    "with flows numbered FLOW 01, FLOW 02, ... Decide whether the window is BENIGN or "
    "MALICIOUS and respond with ONLY a JSON object matching this schema: "
    '{"verdict","severity","attack_tier","mitre_technique","evidence_flows","reasoning"}. '
    "evidence_flows is the list of flow numbers that justify a MALICIOUS verdict."
)

_TIER = {
    "T1071.001": "MULTI_STAGE_C2",   # web C2
    "T1071.004": "STEALTH_BEACON",   # DNS C2 / tunneling
    "T1041": "EXFIL",
    "T1133": "MULTI_STAGE_C2",       # external remote services (persistent access)
    "T1595": "COMMODITY", "T1046": "COMMODITY", "T1110": "COMMODITY",
    "T1498": "COMMODITY", "T1499": "COMMODITY", "T1190": "COMMODITY",
    "T1203": "COMMODITY", "T1210": "COMMODITY",
}
_SEVERITY = {"T1041": "CRITICAL", "T1071.004": "HIGH", "T1071.001": "HIGH",
             "T1595": "MEDIUM"}


def _target(w: dict) -> dict:
    if w["label"] != "MALICIOUS":
        return {"verdict": "BENIGN", "severity": "LOW", "attack_tier": "NONE",
                "mitre_technique": None, "evidence_flows": [],
                "reasoning": "No flow in the window matches a known malicious pattern; "
                             "traffic is consistent with routine multi-destination activity."}
    mitre = w.get("mitre")
    ev = w.get("evidence_flows", [])
    f = w["features"]
    reasoning = (
        f"{len(ev)} of {int(f['flow_count'])} flows show the malicious pattern; "
        f"IAT cv={f['iat_cv']:.2f}, DNS entropy={f['dns_max_entropy']:.2f}, "
        f"{int(f['unique_dst_ips'])} destinations. Technique {mitre}."
    )
    return {"verdict": "MALICIOUS", "severity": _SEVERITY.get(mitre, "HIGH"),
            "attack_tier": _TIER.get(mitre, "COMMODITY"),
            "mitre_technique": mitre, "evidence_flows": ev, "reasoning": reasoning}


def _example(w: dict) -> dict:
    return {"messages": [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": w["serialized_text"]},
        {"role": "assistant", "content": json.dumps(_target(w))},
    ], "run_id": w.get("run_id", "?"), "label": w["label"]}


def build(windows_glob: str, out_dir: str, val_runs: int = 1) -> dict:
    rows = [json.loads(l) for p in sorted(glob.glob(windows_glob))
            for l in Path(p).read_text().splitlines() if l.strip()]
    runs = sorted({r.get("run_id", "?") for r in rows})
    val = set(runs[-val_runs:]) if len(runs) > val_runs else set()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    counts = {"train": 0, "val": 0}
    with (out / "train.jsonl").open("w") as tr, (out / "val.jsonl").open("w") as va:
        for r in rows:
            fh = va if r.get("run_id") in val else tr
            fh.write(json.dumps(_example(r)) + "\n")
            counts["val" if r.get("run_id") in val else "train"] += 1
    summary = {"examples": len(rows), **counts, "val_runs": sorted(val)}
    print(json.dumps(summary))
    return summary


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--windows", default="data/windows/*.jsonl")
    p.add_argument("--out", default="data/sft")
    p.add_argument("--val-runs", type=int, default=1)
    a = p.parse_args()
    build(a.windows, a.out, a.val_runs)


if __name__ == "__main__":
    main()
