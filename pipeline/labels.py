"""Join ground truth to Zeek flows and derive window labels.

Rule (docs/PROJECT_PLAN.md, M1):
- Flow is malicious if its 5-tuple matches a run-log / labelled attack flow
  within TIME_TOLERANCE_S of its start time.
- Window is MALICIOUS if any flow in it is malicious.
- Window MITRE label = majority technique of its malicious flows.
"""
from collections import Counter

TIME_TOLERANCE_S = 2.0


def window_label(flow_labels: list[str | None]) -> tuple[str, str | None]:
    """flow_labels: MITRE ID per flow, or None for benign flows."""
    malicious = [m for m in flow_labels if m is not None]
    if not malicious:
        return "BENIGN", None
    return "MALICIOUS", Counter(malicious).most_common(1)[0][0]
