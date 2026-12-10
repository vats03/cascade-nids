"""Label Zeek flows from a labelled-flow CSV (CICFlowMeter-style: CIC-IDS2017/2018,
UNSW-NB15). Prefer the Engelen et al. (2021) corrected CIC-IDS2017 labels.

The join is on a direction-agnostic 5-tuple (unordered IP pair, unordered port pair,
protocol) plus a time tolerance. CSV timestamps are often local wall-clock while PCAP
timestamps are epoch UTC, so the default tolerance is wide and matching is effectively
5-tuple-dominant; build_windows reports the match rate so a bad join is visible rather
than silent. Benign/Normal labels map to None (benign); any other label is the attack
tag carried into the window label.
"""
from __future__ import annotations

import csv
from datetime import datetime

_PROTO = {"6": "tcp", "17": "udp", "1": "icmp", "tcp": "tcp", "udp": "udp", "icmp": "icmp"}
_BENIGN = {"benign", "normal", "", "0"}
_TS_FORMATS = ("%d/%m/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p",
               "%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M")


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
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            continue
    return 0.0


def _key(ip1, p1, ip2, p2, proto) -> tuple:
    a, b = sorted([(str(ip1), int(p1 or 0)), (str(ip2), int(p2 or 0))])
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
    """Return the attack tag for a Zeek flow, or None if benign/unmatched.

    The join trusts the 5-tuple. The key includes the ephemeral source port, so it is
    effectively unique per connection, and CIC-IDS2017 CSV timestamps are ambiguous and
    mis-parse (FTP/SSH times come out scrambled), so gating on time wrongly drops true
    matches (SSH-Patator went from 2951 to 0 with a 6h gate). With tol=None (default) the
    nearest-in-time candidate's label is returned with no time gate; pass a numeric tol
    only when the CSV timestamps are known-reliable and you want a time check."""
    k = _key(flow["orig_h"], flow["orig_p"], flow["resp_h"], flow["resp_p"], flow["proto"])
    cands = index.get(k)
    if not cands:
        return None
    best = min(cands, key=lambda tl: abs(tl[0] - flow["ts"]))
    if tol is None or best[0] == 0.0 or abs(best[0] - flow["ts"]) <= tol:
        return best[1]
    return None
