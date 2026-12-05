"""Scripted multi-stage implant (lab-only, hardcoded lab targets).

States: RECON -> BEACON (HTTPS, 20-35% jitter) -> DNS_FALLBACK (on 403/drop)
-> EXFIL (chunked base64 POSTs).

Every network action is appended to /runlogs/<RUN_ID>.jsonl as:
{"ts_utc", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "state", "mitre"}
This run-log is the ground truth used by pipeline/labels.py.
"""
import json
import os
from datetime import datetime, timezone

RUNLOG = f"/runlogs/{os.environ.get('RUN_ID', 'run_01')}.jsonl"
ALLOWED_TARGETS = {os.environ.get("C2_HOST"), os.environ.get("TARGET_HOST")}


def log_action(**fields) -> None:
    fields["ts_utc"] = datetime.now(timezone.utc).isoformat()
    with open(RUNLOG, "a") as f:
        f.write(json.dumps(fields) + "\n")


if __name__ == "__main__":
    raise NotImplementedError("M1: implement the state machine")
