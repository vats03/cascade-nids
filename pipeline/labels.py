"""Flow- and window-level ground-truth labeling from run logs."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from pathlib import Path

TIME_TOLERANCE_S = 2.0


def load_runlog(path: str | Path) -> list[dict]:
    """Load run-log JSONL entries ({ts_utc, dst_ip, dst_port, proto, state, mitre, [src_ip]})."""
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        r["_epoch"] = datetime.fromisoformat(r["ts_utc"]).timestamp()
        out.append(r)
    return out


def label_flow(flow: dict, runlog: list[dict], tol: float = TIME_TOLERANCE_S) -> str | None:
    """Return the matched MITRE technique for a flow within tol seconds, or None."""
    for r in runlog:
        if r.get("src_ip") and flow["orig_h"] != r["src_ip"]:
            continue
        if (flow["resp_h"] == r.get("dst_ip")
                and flow["resp_p"] == int(r.get("dst_port", -1))
                and flow["proto"] == r.get("proto")
                and abs(flow["ts"] - r["_epoch"]) <= tol):
            return r.get("mitre")
    return None


def window_label(flow_mitres: list[str | None]) -> tuple[str, str | None]:
    malicious = [m for m in flow_mitres if m is not None]
    if not malicious:
        return "BENIGN", None
    return "MALICIOUS", Counter(malicious).most_common(1)[0][0]
