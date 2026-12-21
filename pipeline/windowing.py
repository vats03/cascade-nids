"""Group flows into per-internal-host, 60 s tumbling windows (no overlap)."""
from __future__ import annotations

import hashlib
import ipaddress


def _is_internal(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def window_id(pcap: str, host: str, bucket: int) -> str:
    h = hashlib.sha1(f"{pcap}|{host}|{bucket}".encode()).hexdigest()[:12]
    return f"win_{h}"


def make_windows(flows: list[dict], internal_cidrs: list[str], pcap: str,
                 window_s: int = 60, max_flows: int = 40) -> list[dict]:
    """Key each flow by its internal host and ts bucket. Internal host is orig_h if
    internal, else resp_h if internal, else the flow is skipped (external-to-external)."""
    nets = [ipaddress.ip_network(c) for c in internal_cidrs]
    groups: dict[tuple[str, int], list[dict]] = {}
    for f in flows:
        if _is_internal(f["orig_h"], nets):
            host = f["orig_h"]
        elif _is_internal(f["resp_h"], nets):
            host = f["resp_h"]
        else:
            continue
        bucket = int(f["ts"] // window_s)
        groups.setdefault((host, bucket), []).append(f)

    windows = []
    for (host, bucket), fs in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        fs = sorted(fs, key=lambda f: f["ts"])[:max_flows]  # earliest flows first; deterministic truncation
        windows.append({
            "window_id": window_id(pcap, host, bucket),
            "host": host,
            "bucket": bucket,
            "start_ts": bucket * window_s,
            "flows": fs,
        })
    return windows
