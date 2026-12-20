"""Build labeled, sanitized 60 s per-host flow windows from a PCAP via Zeek.

Writes data/windows.jsonl (one window per line: window_id, host, start_ts, label,
mitre, features, serialized_text) and data/forensics/<window_id>.json.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .features import compute_features
from .labels import label_flow, load_runlog, window_label
from .labels_csv import label_flow_csv, load_label_csv
from .loader import load_flows
from .serialize import serialize_window
from .taxonomy import classify
from .windowing import make_windows
from .zeek_runner import run_zeek


def build(pcap: str, runlog_path: str, internal_net: str, out: str,
          zeek_dir: str | None = None, label_csv: str | None = None) -> int:
    cidrs = [c.strip() for c in internal_net.split(",")]
    zdir = Path(zeek_dir) if zeek_dir else run_zeek(Path(pcap), Path("data/zeek") / Path(pcap).stem)
    flows = load_flows(zdir)
    windows = make_windows(flows, cidrs, pcap=Path(pcap).name)

    # Label source: CICFlowMeter-style CSV(s) (public datasets) or the lab run-log.
    # label_csv may be a comma-separated list (a day's PCAP can have several CSVs,
    # e.g. Friday morning + afternoon-PortScan + afternoon-DDoS).
    if label_csv:
        csv_index: dict = {}
        for p in (s.strip() for s in label_csv.split(",") if s.strip()):
            for k, v in load_label_csv(p).items():
                csv_index.setdefault(k, []).extend(v)
        tag_flow = lambda f: label_flow_csv(f, csv_index)
    else:
        runlog = load_runlog(runlog_path)
        tag_flow = lambda f: label_flow(f, runlog)

    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fdir = out_path.parent / "forensics"
    fdir.mkdir(parents=True, exist_ok=True)

    run_id = Path(pcap).stem
    n_mal = n_matched = n_flows = 0
    with out_path.open("w") as fh:
        for w in windows:
            mitres = [tag_flow(f) for f in w["flows"]]
            n_flows += len(w["flows"])
            n_matched += sum(1 for m in mitres if m is not None)
            label, mitre_tag = window_label(mitres)
            n_mal += label == "MALICIOUS"
            # Normalize the raw tag (dataset label or MITRE id) to canonical taxonomy.
            # MITRE is the model target; OWASP/CVE are deterministic lookups, not guesses.
            tax = classify(mitre_tag)
            mitre = tax["mitre"][0] if tax["mitre"] else None
            # 1-indexed positions of the malicious flows = evidence-flow ground truth,
            # matching the FLOW NN numbering in the serialized text.
            evidence_flows = [i + 1 for i, m in enumerate(mitres) if m is not None]
            text, forensics = serialize_window(w, cidrs)
            (fdir / f"{w['window_id']}.json").write_text(json.dumps(forensics, indent=2))
            fh.write(json.dumps({
                "window_id": w["window_id"],
                "run_id": run_id,
                "host": w["host"],
                "start_ts": w["start_ts"],
                "label": label,
                "mitre": mitre,
                "mitre_label": mitre_tag,
                "taxonomy": {"mitre": tax["mitre"], "owasp_web": tax["owasp_web"],
                             "cve": tax["cve"]},
                "evidence_flows": evidence_flows,
                "features": compute_features(w["flows"]),
                "serialized_text": text,
            }) + "\n")
    match_pct = (100.0 * n_matched / n_flows) if n_flows else 0.0
    print(f"wrote {len(windows)} windows ({n_mal} malicious) to {out_path}; "
          f"{n_matched}/{n_flows} flows matched a malicious label ({match_pct:.1f}%)")
    return len(windows)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--pcap", required=True)
    p.add_argument("--runlog", default="")
    p.add_argument("--internal-net", required=True, help="comma-separated CIDRs")
    p.add_argument("--out", default="data/windows.jsonl")
    p.add_argument("--zeek-dir", default=None, help="skip Zeek, use existing logs")
    p.add_argument("--label-csv", default=None, help="CICFlowMeter-style labelled-flow CSV")
    a = p.parse_args()
    build(a.pcap, a.runlog, a.internal_net, a.out, a.zeek_dir, a.label_csv)


if __name__ == "__main__":
    main()
