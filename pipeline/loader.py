"""Load Zeek JSON logs (LogAscii::use_json=T) and enrich conn flows with dns/ssl by uid."""
from __future__ import annotations

import json
from pathlib import Path


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def load_flows(zeek_dir: str | Path) -> list[dict]:
    """Return conn flows, each enriched with any dns/ssl records sharing its uid."""
    d = Path(zeek_dir)
    dns_by_uid: dict[str, list[dict]] = {}
    for r in _read_jsonl(d / "dns.log"):
        dns_by_uid.setdefault(r.get("uid", ""), []).append(r)
    ssl_by_uid: dict[str, list[dict]] = {}
    for r in _read_jsonl(d / "ssl.log"):
        ssl_by_uid.setdefault(r.get("uid", ""), []).append(r)

    flows = []
    for c in _read_jsonl(d / "conn.log"):
        uid = c.get("uid", "")
        flows.append({
            "ts": float(c.get("ts", 0.0)),
            "uid": uid,
            "orig_h": c.get("id.orig_h", ""),
            "orig_p": int(c.get("id.orig_p", 0)),
            "resp_h": c.get("id.resp_h", ""),
            "resp_p": int(c.get("id.resp_p", 0)),
            "proto": c.get("proto", ""),
            "service": c.get("service", ""),
            "duration": float(c.get("duration", 0.0) or 0.0),
            "orig_bytes": int(c.get("orig_bytes", 0) or 0),
            "resp_bytes": int(c.get("resp_bytes", 0) or 0),
            "orig_pkts": int(c.get("orig_pkts", 0) or 0),
            "resp_pkts": int(c.get("resp_pkts", 0) or 0),
            "conn_state": c.get("conn_state", ""),
            "dns": dns_by_uid.get(uid, []),
            "ssl": ssl_by_uid.get(uid, []),
        })
    flows.sort(key=lambda f: f["ts"])
    return flows
