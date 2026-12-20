"""Tier-0 Suricata runner: alert parsing (noise dropped, MITRE pulled from rule metadata),
windowing onto (host, start_ts) buckets, and the window join. Uses a crafted eve.json, so
no Suricata binary or real malware is needed."""
import json

from pipeline.suricata_runner import (
    _mitre_techniques,
    enrich_windows,
    parse_alerts,
    windowize_alerts,
)

CIDR = ["192.168.10.0/24"]

EVE_LINES = [
    # real ET threat alert, MITRE as dict-of-lists metadata
    {"event_type": "alert", "timestamp": "2017-07-05T09:02:05.000000+0000",
     "src_ip": "192.168.10.12", "dest_ip": "8.8.8.8",
     "alert": {"signature": "ET MALWARE Cobalt Strike Beacon", "signature_id": 2027000,
               "category": "A Network Trojan was detected", "severity": 1,
               "metadata": {"mitre_technique_id": ["T1071.001"], "mitre_tactic_id": ["TA0011"]}}},
    # decoder noise -> dropped
    {"event_type": "alert", "timestamp": "2017-07-05T09:02:10.000000+0000",
     "src_ip": "192.168.10.12", "dest_ip": "8.8.8.8",
     "alert": {"signature": "SURICATA TCPv4 invalid checksum", "signature_id": 2200074,
               "category": "Generic Protocol Command Decode", "severity": 3, "metadata": {}}},
    # non-alert event -> ignored
    {"event_type": "dns", "timestamp": "2017-07-05T09:02:11.000000+0000"},
    # second real alert, same host+minute, MITRE as flat list-of-strings metadata
    {"event_type": "alert", "timestamp": "2017-07-05T09:02:40.000000+0000",
     "src_ip": "10.0.0.9", "dest_ip": "192.168.10.12",
     "alert": {"signature": "ET CNC Known C2", "signature_id": 2500000,
               "category": "Malware Command and Control Activity Detected", "severity": 2,
               "metadata": ["former_category MALWARE", "mitre_technique_id T1041"]}},
]


def _write_eve(tmp_path):
    p = tmp_path / "eve.json"
    p.write_text("\n".join(json.dumps(x) for x in EVE_LINES))
    return str(p)


def test_mitre_extraction_both_metadata_shapes():
    assert _mitre_techniques({"mitre_technique_id": ["T1071.001", "junk"]}) == ["T1071.001"]
    assert _mitre_techniques(["mitre_technique_id T1041"]) == ["T1041"]
    assert _mitre_techniques({}) == []
    assert _mitre_techniques(None) == []


def test_parse_drops_noise_keeps_threats(tmp_path):
    alerts = parse_alerts(_write_eve(tmp_path))
    sigs = [a["signature"] for a in alerts]
    assert "ET MALWARE Cobalt Strike Beacon" in sigs
    assert "ET CNC Known C2" in sigs
    assert all(not s.startswith("SURICATA ") for s in sigs)   # decoder noise gone
    assert len(alerts) == 2
    cobalt = next(a for a in alerts if a["signature"].startswith("ET MALWARE"))
    assert cobalt["mitre_techniques"] == ["T1071.001"] and cobalt["severity"] == 1


def test_parse_keep_noise_flag(tmp_path):
    assert len(parse_alerts(_write_eve(tmp_path), drop_noise=False)) == 3  # incl. checksum


def test_windowize_and_enrich(tmp_path):
    alerts = parse_alerts(_write_eve(tmp_path))
    aw = windowize_alerts(alerts, CIDR)
    # both threat alerts are on host 192.168.10.12 in the same 09:02 minute bucket
    assert len(aw) == 1
    (host, start_ts), agg = next(iter(aw.items()))
    assert host == "192.168.10.12" and start_ts % 60 == 0
    assert agg["n_alerts"] == 2
    assert agg["max_severity"] == 1                      # min() = most severe
    assert set(agg["mitre_techniques"]) == {"T1071.001", "T1041"}

    windows = [{"host": "192.168.10.12", "start_ts": start_ts, "window_id": "w1"},
               {"host": "192.168.10.99", "start_ts": start_ts, "window_id": "w2"}]
    hit = enrich_windows(windows, aw)
    assert hit == 1
    assert windows[0]["suricata"]["n_alerts"] == 2
    assert windows[1]["suricata"]["n_alerts"] == 0       # no match -> empty summary
