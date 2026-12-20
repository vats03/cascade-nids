"""Ground-truth logger. Every malicious action appends one line here; the labeller
(pipeline/labels.py) joins these to Zeek flows on 5-tuple + time."""
import json
import os
from datetime import datetime, timezone


def log(**fields) -> None:
    fields["ts_utc"] = datetime.now(timezone.utc).isoformat()
    path = f"/runlogs/{os.environ.get('RUN_ID', 'run_01')}.jsonl"
    with open(path, "a") as f:
        f.write(json.dumps(fields) + "\n")
