"""P1 orchestrator: PCAP -> Zeek -> labelled, sanitized windows.

Writes data/windows.jsonl (one window per line: window_id, host, start_ts, label,
mitre, features, serialized_text) and data/forensics/<window_id>.json.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .features import compute_features
from .labels import label_flow, load_runlog, window_label
from .loader import load_flows
from .serialize import serialize_window
from .windowing import make_windows
from .zeek_runner import run_zeek


def build(pcap: str, runlog_path: str, internal_net: str, out: str,
          zeek_dir: str | None = None) -> int:
    cidrs = [c.strip() for c in internal_net.split(",")]
    zdir = Path(zeek_dir) if zeek_dir else run_zeek(Path(pcap), Path("data/zeek") / Path(pcap).stem)
    flows = load_flows(zdir)
    windows = make_windows(flows, cidrs, pcap=Path(pcap).name)
    runlog = load_runlog(runlog_path)

    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fdir = out_path.parent / "forensics"
    fdir.mkdir(parents=True, exist_ok=True)

    run_id = Path(pcap).stem
    n_mal = 0
    with out_path.open("w") as fh:
        for w in windows:
            mitres = [label_flow(f, runlog) for f in w["flows"]]
            label, mitre = window_label(mitres)
            n_mal += label == "MALICIOUS"
            text, forensics = serialize_window(w, cidrs)
            (fdir / f"{w['window_id']}.json").write_text(json.dumps(forensics, indent=2))
            fh.write(json.dumps({
                "window_id": w["window_id"],
                "run_id": run_id,
                "host": w["host"],
                "start_ts": w["start_ts"],
                "label": label,
                "mitre": mitre,
                "features": compute_features(w["flows"]),
                "serialized_text": text,
            }) + "\n")
    print(f"wrote {len(windows)} windows ({n_mal} malicious) to {out_path}")
    return len(windows)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--pcap", required=True)
    p.add_argument("--runlog", default="")
    p.add_argument("--internal-net", required=True, help="comma-separated CIDRs")
    p.add_argument("--out", default="data/windows.jsonl")
    p.add_argument("--zeek-dir", default=None, help="skip Zeek, use existing logs")
    a = p.parse_args()
    build(a.pcap, a.runlog, a.internal_net, a.out, a.zeek_dir)


if __name__ == "__main__":
    main()
