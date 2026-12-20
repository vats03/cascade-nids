"""Tests for the demo Suricata fold (demo/fold_suricata.py).

The fold joins real `suricata_runner --summary-out` output onto the recorded demo
windows. It must join by (host, window start) and never invent an alert.
"""
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_spec = importlib.util.spec_from_file_location("fold_suricata", ROOT / "demo" / "fold_suricata.py")
fold = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fold)


def test_epoch_is_utc():
    assert fold.epoch("2017-07-05T15:17:00Z") == int(
        datetime(2017, 7, 5, 15, 17, tzinfo=timezone.utc).timestamp())


def test_fold_joins_by_host_and_window_and_leaves_misses_empty():
    e_hit = {"host_ip": "192.168.10.50", "window_start_utc": "2017-07-05T15:17:00Z",
             "suricata_signatures": {}}
    e_miss = {"host_ip": "192.168.10.8", "window_start_utc": "2017-07-05T15:18:00Z",
              "suricata_signatures": {}}
    key = f"192.168.10.50|{fold.epoch('2017-07-05T15:17:00Z')}"
    summ = {key: {"signatures": {"ET SCAN Nmap Scripting Engine": 3}, "mitre_techniques": ["T1595"]}}
    hit, techs = fold.fold([e_hit, e_miss], summ)
    assert hit == 1
    assert e_hit["suricata_signatures"] == {"ET SCAN Nmap Scripting Engine": 3}
    assert e_miss["suricata_signatures"] == {}  # no alert -> nothing invented
    assert techs == {"T1595"}


def test_load_summaries_merges_counts_across_days(tmp_path):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(json.dumps({"h|1": {"signatures": {"S": 1}, "mitre_techniques": ["T1"]}}))
    b.write_text(json.dumps({"h|1": {"signatures": {"S": 2, "T": 1}, "mitre_techniques": ["T2"]}}))
    merged = fold.load_summaries([str(a), str(b)])
    assert merged["h|1"]["signatures"] == {"S": 3, "T": 1}
    assert set(merged["h|1"]["mitre_techniques"]) == {"T1", "T2"}
