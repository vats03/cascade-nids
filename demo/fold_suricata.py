"""Fold real Suricata (ET Open) alerts into the demo's Tier-0 panel.

The demo ships with empty `suricata_signatures` because the recorded cascade run
used ET Open on traffic that tripped no commodity rules. To show *real* Tier-0
hits, run Suricata on the CIC-IDS2017 PCAPs (on a machine that has Suricata and
the PCAPs), then fold the result in with this script.

Pipeline:
  1) per CIC day PCAP, write a per-window summary:
       suricata-update          # fetch the ET Open ruleset once
       python3 -m pipeline.suricata_runner \\
         --pcap Monday.pcap --internal-net 192.168.10.0/24 --summary-out suri_mon.json
       # ... repeat for Tuesday..Friday ...
  2) fold the summaries into the demo and regenerate data.json:
       python3 demo/fold_suricata.py --summary suri_mon.json --summary suri_tue.json \\
         --summary suri_wed.json --summary suri_thu.json --summary suri_fri.json

Join is by host + window start (the summary keys are "<host>|<start_ts>", the same
60 s buckets the demo windows use). A window with no alert is left empty; nothing
is fabricated. Commit demo/demo_events.json + demo/data.json and the live app updates.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent


def epoch(iso: str) -> int:
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp())


def load_summaries(paths: list[str]) -> dict[str, dict]:
    """Merge one or more `suricata_runner --summary-out` files ({"host|ts": agg})."""
    merged: dict[str, dict] = {}
    for p in paths:
        for key, agg in json.loads(Path(p).read_text()).items():
            if key not in merged:
                merged[key] = {"signatures": dict(agg.get("signatures", {})),
                               "mitre_techniques": list(agg.get("mitre_techniques", []))}
            else:
                for sig, n in agg.get("signatures", {}).items():
                    merged[key]["signatures"][sig] = merged[key]["signatures"].get(sig, 0) + n
                merged[key]["mitre_techniques"] += [t for t in agg.get("mitre_techniques", [])
                                                    if t not in merged[key]["mitre_techniques"]]
    return merged


def fold(events: list[dict], summ: dict[str, dict]) -> tuple[int, set[str]]:
    hit, techs = 0, set()
    for e in events:
        agg = summ.get(f"{e['host_ip']}|{epoch(e['window_start_utc'])}")
        if agg and agg.get("signatures"):
            e["suricata_signatures"] = agg["signatures"]
            techs.update(agg.get("mitre_techniques", []))
            hit += 1
    return hit, techs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", action="append", required=True,
                    help="suricata_runner --summary-out json (repeatable, one per PCAP/day)")
    ap.add_argument("--events", default=str(HERE / "demo_events.json"))
    ap.add_argument("--out", default=None, help="output events path (default: overwrite --events)")
    ap.add_argument("--no-regen", action="store_true", help="do not regenerate demo/data.json")
    a = ap.parse_args()
    out = a.out or a.events

    summ = load_summaries(a.summary)
    events = json.loads(Path(a.events).read_text())
    hit, techs = fold(events, summ)
    Path(out).write_text(json.dumps(events))
    print(json.dumps({"events": len(events), "summary_windows": len(summ),
                      "windows_with_alerts": hit, "suricata_mitre": sorted(techs)}))

    if not a.no_regen and Path(out).resolve() == (HERE / "demo_events.json").resolve():
        import subprocess
        import sys
        subprocess.run([sys.executable, str(HERE / "build_demo_data.py")], check=True)
        print("regenerated demo/data.json")


if __name__ == "__main__":
    main()
