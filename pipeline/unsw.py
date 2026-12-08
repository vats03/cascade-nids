"""Load UNSW-NB15 full-record CSVs (headerless, 49 columns) into the pipeline's flow schema,
window per monitored host (60 s, reusing windowing.py), label each window from attack_cat via
unsw_taxonomy, and emit window records in the same shape as pipeline.build_windows so Stage-2
SFT data can be built from them with model.stage2.build_sft_data.

Honest caveat (input-distribution shift): UNSW-NB15 is a synthetic-testbed capture of
NetFlow-style per-flow records. Mapped into the Zeek-derived schema, it has no DNS-query or
TLS-SNI detail (so those window features are 0) and uses UNSW's own connection-state codes
(so failed_conn_ratio does not align with the Zeek S0/REJ/RSTO/RSTR set). These windows are
therefore a different input distribution from the CIC/Zeek windows the model trained on; any
result that mixes them says so.

Column order is the documented 49-field UNSW-NB15 layout (names in UNSW-NB15_features.csv):
0 srcip 1 sport 2 dstip 3 dsport 4 proto 5 state 6 dur 7 sbytes 8 dbytes ... 13 service ...
16 Spkts 17 Dpkts ... 28 Stime 29 Ltime ... 47 attack_cat 48 Label.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
from collections import Counter
from pathlib import Path

from .features import compute_features
from .serialize import serialize_window
from .unsw_taxonomy import classify
from .windowing import make_windows

# 0-indexed columns we use
C_SRCIP, C_SPORT, C_DSTIP, C_DSPORT, C_PROTO, C_STATE, C_DUR = 0, 1, 2, 3, 4, 5, 6
C_SBYTES, C_DBYTES, C_SERVICE, C_SPKTS, C_DPKTS = 7, 8, 13, 16, 17
C_STIME, C_ATTACK_CAT, C_LABEL = 28, 47, 48
N_COLS = 49

# UNSW-NB15 monitored server subnet; windows are per-victim-host, mirroring CIC's
# per-internal-host framing (the attacker/client subnets are external).
DEFAULT_INTERNAL = "149.171.126.0/24"


def _int(x: str) -> int:
    """Parse a UNSW numeric cell: integer, hex (0x..), or '-'/'' -> 0."""
    x = (x or "").strip()
    if not x or x == "-":
        return 0
    try:
        return int(x)
    except ValueError:
        try:
            return int(x, 16)
        except ValueError:
            return 0


def _float(x: str) -> float:
    x = (x or "").strip()
    try:
        return float(x)
    except ValueError:
        return 0.0


def row_to_flow(row: list[str], i: int) -> dict | None:
    """One CSV row -> pipeline flow dict, or None if the row is malformed. Carries the
    UNSW label/attack_cat so windowing can tag malicious flows."""
    if len(row) < N_COLS:
        return None
    src = (row[C_SRCIP] or "").lstrip("﻿").strip()   # strip any UTF-8 BOM
    dst = (row[C_DSTIP] or "").strip()
    try:
        ipaddress.ip_address(src)
        ipaddress.ip_address(dst)
    except ValueError:
        return None
    return {
        "ts": _float(row[C_STIME]),
        "uid": f"unsw_{i}",
        "orig_h": src, "orig_p": _int(row[C_SPORT]),
        "resp_h": dst, "resp_p": _int(row[C_DSPORT]),
        "proto": (row[C_PROTO] or "").strip(),
        "service": (row[C_SERVICE] or "").strip(),
        "duration": _float(row[C_DUR]),
        "orig_bytes": _int(row[C_SBYTES]), "resp_bytes": _int(row[C_DBYTES]),
        "orig_pkts": _int(row[C_SPKTS]), "resp_pkts": _int(row[C_DPKTS]),
        "conn_state": (row[C_STATE] or "").strip(),
        "dns": [], "ssl": [],
        # UNSW ground truth, used only for labelling (not serialised to the model):
        "_label": _int(row[C_LABEL]),
        "_attack_cat": (row[C_ATTACK_CAT] or "").strip(),
    }


def load_unsw(path: str, max_rows: int | None = None) -> list[dict]:
    flows = []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        for i, row in enumerate(csv.reader(fh)):
            f = row_to_flow(row, i)
            if f is not None:
                flows.append(f)
            if max_rows and len(flows) >= max_rows:
                break
    return flows


def _window_label(flows: list[dict]) -> tuple[str, str | None, str | None, list[int]]:
    """Label a window from its flows' UNSW attack_cat. MALICIOUS if any flow has Label==1.
    mitre = most common MAPPED technique among attack flows (None if all unmapped, e.g.
    Generic). evidence_flows = 1-indexed positions of attack flows (matching FLOW NN)."""
    evidence = [i + 1 for i, f in enumerate(flows) if f["_label"] == 1]
    if not evidence:
        return "BENIGN", None, None, []
    techs, cats = [], []
    for f in flows:
        if f["_label"] != 1:
            continue
        c = classify(f["_attack_cat"])
        if c:
            cats.append(c["mitre_label"])
            if c["mitre"]:
                techs.append(c["mitre"])
    mitre = Counter(techs).most_common(1)[0][0] if techs else None
    mitre_label = Counter(cats).most_common(1)[0][0] if cats else "Attack"
    return "MALICIOUS", mitre, mitre_label, evidence


def build(csv_path: str, out: str, internal_net: str = DEFAULT_INTERNAL,
          run_id: str = "unsw-nb15-1", max_rows: int | None = None,
          max_benign_windows: int | None = None, seed: int = 42) -> dict:
    cidrs = [c.strip() for c in internal_net.split(",")]
    flows = load_unsw(csv_path, max_rows=max_rows)
    windows = make_windows(flows, cidrs, pcap=run_id)

    import random
    rng = random.Random(seed)

    def _record(w) -> dict:
        label, mitre, mitre_label, evidence = _window_label(w["flows"])
        text, _forensics = serialize_window(w, cidrs)
        return {"window_id": w["window_id"], "run_id": run_id, "host": w["host"],
                "start_ts": w["start_ts"], "label": label, "mitre": mitre,
                "mitre_label": mitre_label,
                "taxonomy": {"mitre": [mitre] if mitre else [], "owasp_web": [], "cve": []},
                "evidence_flows": evidence,
                "features": compute_features(w["flows"]),
                "serialized_text": text}

    all_recs = [_record(w) for w in windows]
    mal = [r for r in all_recs if r["label"] == "MALICIOUS"]
    ben = [r for r in all_recs if r["label"] == "BENIGN"]
    if max_benign_windows is not None and len(ben) > max_benign_windows:
        ben = rng.sample(ben, max_benign_windows)   # keep ALL malicious, sample benign
    records = mal + ben
    rng.shuffle(records)
    cat_counts: Counter = Counter(r["mitre"] or "unmapped" for r in mal)

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    n_mal = sum(1 for r in records if r["label"] == "MALICIOUS")
    summary = {"flows": len(flows), "windows": len(records), "malicious_windows": n_mal,
               "benign_windows": len(records) - n_mal,
               "technique_windows": dict(cat_counts.most_common())}
    print(json.dumps(summary))
    return summary


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--csv", required=True, help="UNSW-NB15_N.csv (headerless, 49 cols)")
    p.add_argument("--out", default="data/windows_unsw/unsw_1.jsonl")
    p.add_argument("--internal-net", default=DEFAULT_INTERNAL)
    p.add_argument("--run-id", default="unsw-nb15-1")
    p.add_argument("--max-rows", type=int, default=None, help="cap flows read (for a subset)")
    p.add_argument("--max-benign-windows", type=int, default=None,
                   help="cap benign windows kept (balance/size)")
    a = p.parse_args()
    build(a.csv, a.out, a.internal_net, a.run_id, a.max_rows, a.max_benign_windows)


if __name__ == "__main__":
    main()
