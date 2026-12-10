"""Cascade result assembly: cleared windows are BENIGN by the gate, escalated windows take
the Stage-2 verdict, and escalated windows with no/failed Stage-2 output stay ESCALATED."""
from model.cascade import assemble_results


def _w(wid, decision, override=None):
    return {"window_id": wid, "host": "10.0.0.1", "start_ts": 0, "n_flows": 5,
            "stage1_prob": 0.5, "stage1_decision": decision, "stage1_override": override}


def test_cleared_is_benign_by_gate():
    out = assemble_results([_w("a", "BENIGN")], verdicts={}, run_stage2=True)
    assert out[0]["final_verdict"] == "BENIGN" and out[0]["decided_by"] == "stage1_gate"
    assert out[0]["final_mitre"] is None


def test_escalated_takes_stage2_verdict():
    verdicts = {"b": {"verdict": {"verdict": "MALICIOUS", "mitre_technique": "T1071.001",
                                  "evidence_flows": [1, 2], "severity": "HIGH"}}}
    out = assemble_results([_w("b", "ESCALATE", "periodic_beacon")], verdicts, run_stage2=True)
    r = out[0]
    assert r["final_verdict"] == "MALICIOUS" and r["decided_by"] == "stage2_llm"
    assert r["final_mitre"] == "T1071.001" and r["evidence_flows"] == [1, 2]
    assert r["stage1_override"] == "periodic_beacon"      # heuristic escalation preserved


def test_escalated_without_stage2_stays_escalated():
    # --no-stage2: routed but LLM skipped
    out = assemble_results([_w("c", "ESCALATE")], verdicts={}, run_stage2=False)
    assert out[0]["final_verdict"] == "ESCALATED" and out[0]["decided_by"] == "stage1_gate"


def test_escalated_parse_failure_is_flagged():
    # LLM ran but output did not parse (verdict None)
    out = assemble_results([_w("d", "ESCALATE")], verdicts={"d": {"verdict": None}}, run_stage2=True)
    assert out[0]["final_verdict"] == "ESCALATED_PARSE_FAIL" and out[0]["decided_by"] == "stage2_llm"
