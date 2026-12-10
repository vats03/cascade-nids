"""SFT data builder: targets parse against the Verdict schema; evidence flows carried."""
import json

from model.stage2.build_sft_data import build
from model.stage2.schema import Verdict


def _window(wid, run_id, label, mitre=None, evidence=None):
    return {"window_id": wid, "run_id": run_id, "host": "h", "start_ts": 0,
            "label": label, "mitre": mitre, "evidence_flows": evidence or [],
            "features": {"flow_count": 12, "iat_cv": 0.08, "dns_max_entropy": 3.9,
                         "unique_dst_ips": 3},
            "serialized_text": "[WINDOW START]\nFLOW 01: ...\n[WINDOW END]"}


def test_build_sft(tmp_path):
    wdir = tmp_path / "windows"
    wdir.mkdir()
    (wdir / "run_01.jsonl").write_text("\n".join(json.dumps(w) for w in [
        _window("w1", "run_01", "MALICIOUS", "T1071.001", [2, 3]),
        _window("w2", "run_01", "BENIGN"),
    ]))
    (wdir / "run_02.jsonl").write_text(json.dumps(
        _window("w3", "run_02", "MALICIOUS", "T1041", [5])))

    summary = build(str(wdir / "*.jsonl"), str(tmp_path / "sft"), val_runs=1)
    assert summary["examples"] == 3
    assert summary["val_runs"] == ["run_02"]      # last run held out for val
    assert summary["train"] == 2 and summary["val"] == 1

    for line in (tmp_path / "sft" / "train.jsonl").read_text().splitlines():
        ex = json.loads(line)
        assert [m["role"] for m in ex["messages"]] == ["system", "user", "assistant"]
        v = Verdict.model_validate_json(ex["messages"][2]["content"])  # must parse
        if v.verdict == "MALICIOUS":
            assert v.evidence_flows and v.mitre_technique
        else:
            assert v.evidence_flows == []
