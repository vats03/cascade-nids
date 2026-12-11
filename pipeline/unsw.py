"""Load UNSW-NB15 49-column CSVs into windowed JSONL records."""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import random
from collections import Counter
from pathlib import Path

from .features import compute_features
from .serialize import serialize_window
from .unsw_taxonomy import classify
from .windowing import make_windows

C_SRCIP, C_SPORT, C_DSTIP, C_DSPORT, C_PROTO, C_STATE, C_DUR = 0, 1, 2, 3, 4, 5, 6
C_SBYTES, C_DBYTES, C_SERVICE, C_SPKTS, C_DPKTS = 7, 8, 13, 16, 17
C_STIME, C_ATTACK_CAT, C_LABEL = 28, 47, 48
N_COLS = 49

# UNSW-NB15 monitored server subnet
DEFAULT_INTERNAL = "149.171.126.0/24"


def _int(x: str) -> int:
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
    """Convert one UNSW-NB15 CSV row into a pipeline flow dict, or None if malformed."""
    if len(row) < N_COLS:
        return None
    src = (row[C_SRCIP] or "").lstrip("\ufeff").strip()
    dst = (row[C_DSTIP] or "").strip()
    try:
        ipaddress.ip_address(src)
        ipaddress.ip_address(dst)
    except ValueError:
        return None
    return {
        "ts": _float(row[C_STIME]),
        "uid": f"unsw_{i}",
        "orig_h": src,
        "orig_p": _int(row[C_SPORT]),
        "resp_h": dst,
        "resp_p": _int(row[C_DSPORT]),
        "proto": (row[C_PROTO] or "").strip(),
        "service": (row[C_SERVICE] or "").strip(),
        "duration": _float(row[C_DUR]),
        "orig_bytes": _int(row[C_SBYTES]),
        "resp_bytes": _int(row[C_DBYTES]),
        "orig_pkts": _int(row[C_SPKTS]),
        "resp_pkts": _int(row[C_DPKTS]),
        "conn_state": (row[C_STATE] or "").strip(),
        "dns": [],
        "ssl": [],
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
    """Derive window verdict, dominant MITRE technique, label, and 1-indexed evidence flows."""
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
    mitre = Counter(techs
