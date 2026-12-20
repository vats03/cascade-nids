"""Dashboard events: cascade->event mapping, and the committed demo_events.json data
contract the Streamlit app depends on."""
import json
from pathlib import Path

import pytest

from dashboard.build_events import to_events

APP_COLUMNS = {"alert_id", "detected_at_utc", "host_ip", "verdict", "severity",
               "mitre_technique_id", "decided_by", "stage1_prob", "mitigation_action",
               "latency_ms", "serialized_text", "stage2_json", "evidence_flows"}


def test_to_events_maps_and_orders():
    cascade = [
        {"window_id": "w1", "host": "10.0.0.1", "start_ts": 1499254920, "n_flows": 5,
         "stage1_prob": 0.9, "stage1_decision": "ESCALATE", "stage1_override": None,
         "final_verdict": "MALICIOUS", "final_mitre": "T1071.001", "evidence_flows": [1, 2],
         "severity": "HIGH", "attack_tier": "MULTI_STAGE_C2", "decided_by": "stage2_llm",
         "stage2": {"verdict": "MALICIOUS", "mitre_technique": "T1071.001",
                    "evidence_flows": [1, 2], "reasoning": "beacon"}},
        {"window_id": "w2", "host": "10.0.0.2", "start_ts": 1499254900, "n_flows": 3,
         "stage1_prob": 0.01, "stage1_decision": "BENIGN", "stage1_override": None,
         "final_verdict": "BENIGN", "final_mitre": None, "evidence_flows": [],
         "decided_by": "stage1_gate"},
    ]
    win = {"w1": {"serialized_text": "[WINDOW 1]", "taxonomy": {"owasp_web": ["A06"], "cve": []}},
           "w2": {"serialized_text": "[WINDOW 2]", "taxonomy": {}}}
    ev = to_events(cascade, win)

    assert [e["window_id"] for e in ev] == ["w2", "w1"]           # ordered by start_ts
    mal = next(e for e in ev if e["verdict"] == "MALICIOUS")
    assert mal["decided_by"] == "STAGE2" and mal["mitre_technique_id"] == "T1071.001"
    assert json.loads(mal["stage2_json"])["reasoning"] == "beacon"
    assert mal["latency_ms"] > 1000 and mal["mitigation_action"] == "SIMULATED_ALERT"
    ben = next(e for e in ev if e["verdict"] == "BENIGN")
    assert ben["decided_by"] == "STAGE1" and ben["stage2_json"] is None
    assert ben["mitigation_action"] == "ALLOW"


def test_demo_events_contract():
    p = Path(__file__).resolve().parent.parent / "dashboard" / "demo_events.json"
    if not p.exists():
        pytest.skip("demo_events.json not generated")
    ev = json.loads(p.read_text())
    assert ev and isinstance(ev, list)
    for e in ev:
        assert APP_COLUMNS <= set(e)
        assert e["decided_by"] in ("STAGE1", "STAGE2")
        assert e["verdict"] in ("BENIGN", "MALICIOUS") or e["verdict"].startswith("ESCALATED")
        if e["verdict"] == "MALICIOUS":
            assert e["stage2_json"] and json.loads(e["stage2_json"])["verdict"] == "MALICIOUS"
