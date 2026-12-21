"""Label Zeek flows from CICFlowMeter-style CSVs (CIC-IDS2017/2018, UNSW-NB15).
Prefer Engelen et al. (2021) corrected labels for CIC-IDS2017.
Joins on an unordered 5-tuple (IP/port pairs, protocol).
"""
from __future__ import annotations

import csv
from datetime import datetime, timezone

_PROTO = {"6": "tcp", "17": "udp", "1": "icmp", "tcp": "tcp", "udp": "udp", "icmp": "icmp"}
_BENIGN = {"benign", "normal", "", "0"}
_TS_FORMATS = (
    "%d/%m/%Y %I:%M:%S %p",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%d/%m/%Y %H:%M",
)


def _get(row: dict, *names):
    for n in names:
        for k in row:
            if k.strip().lower() == n:
                return row[k]
    return None


def _ts(s: str) -> float:
    s = (s or "").strip()
    if not s:
        return 0.0
    try:
        return float(s)
    except ValueError:
        pass
    for fmt in _TS_FORMATS:
        try:
            # Treat naive CSV timestamps as UTC so the value is machine-independent.
            # The label join is by 5-tuple with time-gating off by default (see label_flow_csv),
            # so this changes only which candidate wins a same-5-tuple tie, not which rows match.
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return 0.0


def _port(x) -> int:
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


def _key(ip1, p1, ip2, p2, proto) -> tuple:
    a, b = sorted([(str(ip1), _port(p1)), (str(ip2), _port(p2))])
    return (a, b, _PROTO.get(str(proto).strip().lower(), str(proto)))


def load_label_csv(path: str) -> dict:
    """Return {canonical_5tuple_key: [(ts, attack_label_or_None), ...]}."""
    index: dict[tuple, list] = {}
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            sip = _get(row, "source ip", "src ip", "srcip", "source")
            dip = _get(row, "destination ip", "dst ip", "dstip", "destination")
            sp = _get(row, "source port", "src port", "srcport")
            dp = _get(row, "destination port", "dst port", "dstport")
            proto = _get(row, "protocol", "proto")
            ts = _get(row, "timestamp", "ts", "stime")
            label = (_get(row, "label", "attack_cat", "category") or "").strip()
            if sip is None or dip is None:
                continue
            k = _key(sip, sp, dip, dp, proto)
            tag = None if label.lower() in _BENIGN else label
            index.setdefault(k, []).append((_ts(ts), tag))
    return index


def label_flow_csv(flow: dict, index: dict, tol: float | None = None) -> str | None:
    """Return attack tag for a Zeek flow, or None if benign/unmatched.

    tol=None (default) skips time gating because CIC-IDS2017 CSV timestamps
    mis-parse (SSH-Patator dropped 2951 -> 0 with a 6h gate) and the ephemeral
    src port makes the 5-tuple nearly unique. Set tol only for reliable timestamps.
    """
    k = _key(flow["orig_h"], flow["orig_p"], flow["resp_h"], flow["resp_p"], flow["proto"])
    cands = index.get(k)
    if not cands:
        return None
    best = min(cands, key=lambda tl: abs(tl[0] - flow["ts"]))
    if tol is None or best[0] == 0.0 or abs(best[0] - flow["ts"]) <= tol:
        return best[1]
    return None
