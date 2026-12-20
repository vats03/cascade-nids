"""CICFlowMeter-style CSV label adapter: 5-tuple join, direction-agnostic, benign->None."""
from pipeline.labels_csv import label_flow_csv, load_label_csv


def _write(tmp_path):
    csv = tmp_path / "labels.csv"
    csv.write_text(
        "Source IP,Source Port,Destination IP,Destination Port,Protocol,Timestamp,Label\n"
        "192.168.10.5,54321,205.174.165.73,80,6,7/7/2017 10:15:00,DoS Hulk\n"
        "192.168.10.9,50000,8.8.8.8,53,17,7/7/2017 10:16:00,BENIGN\n"
    )
    return csv


def test_csv_label_join(tmp_path):
    idx = load_label_csv(str(_write(tmp_path)))

    # Attack flow, orig/resp in the same direction as the CSV.
    atk = {"orig_h": "192.168.10.5", "orig_p": 54321, "resp_h": "205.174.165.73",
           "resp_p": 80, "proto": "tcp", "ts": 1499422500.0}
    assert label_flow_csv(atk, idx) == "DoS Hulk"

    # 5-tuple trust: a far-off flow timestamp still matches (CIC CSV times are unreliable).
    atk_bad_ts = {**atk, "ts": 0.0}
    assert label_flow_csv(atk_bad_ts, idx) == "DoS Hulk"

    # Same flow with orig/resp reversed must still match (direction-agnostic).
    rev = {"orig_h": "205.174.165.73", "orig_p": 80, "resp_h": "192.168.10.5",
           "resp_p": 54321, "proto": "tcp", "ts": 1499422500.0}
    assert label_flow_csv(rev, idx) == "DoS Hulk"

    # Benign CSV row -> None.
    ben = {"orig_h": "192.168.10.9", "orig_p": 50000, "resp_h": "8.8.8.8",
           "resp_p": 53, "proto": "udp", "ts": 1499422560.0}
    assert label_flow_csv(ben, idx) is None

    # Unknown 5-tuple -> None.
    unk = {"orig_h": "10.0.0.1", "orig_p": 1, "resp_h": "10.0.0.2", "resp_p": 2,
           "proto": "tcp", "ts": 1499422500.0}
    assert label_flow_csv(unk, idx) is None
