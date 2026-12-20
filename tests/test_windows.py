"""End-to-end pipeline test on synthetic Zeek JSON fixtures (no Zeek binary needed)."""
import json
from pathlib import Path

from pipeline.build_windows import build
from pipeline.features import compute_features
from pipeline.labels import label_flow, load_runlog, window_label
from pipeline.loader import load_flows
from pipeline.windowing import make_windows

INTERNAL = ["172.30.0.0/24"]


def _write_fixture(d: Path):
    # conn.log: 2 benign DNS/HTTPS-ish flows + 3 implant beacons to C2 at :8443
    conn = [
        {"ts": 1000.0, "uid": "Cbenign1", "id.orig_h": "172.30.0.40", "id.orig_p": 50000,
         "id.resp_h": "172.30.0.10", "id.resp_p": 8000, "proto": "tcp", "service": "ssl",
         "duration": 0.1, "orig_bytes": 500, "resp_bytes": 1500, "orig_pkts": 5,
         "resp_pkts": 6, "conn_state": "SF"},
        {"ts": 1001.0, "uid": "Cbenign2", "id.orig_h": "172.30.0.40", "id.orig_p": 50001,
         "id.resp_h": "172.30.0.10", "id.resp_p": 53, "proto": "udp", "service": "dns",
         "duration": 0.0, "orig_bytes": 40, "resp_bytes": 80, "orig_pkts": 1,
         "resp_pkts": 1, "conn_state": "SF"},
        {"ts": 1002.0, "uid": "Cmal1", "id.orig_h": "172.30.0.30", "id.orig_p": 40000,
         "id.resp_h": "172.30.0.20", "id.resp_p": 8443, "proto": "tcp", "service": "ssl",
         "duration": 0.2, "orig_bytes": 200, "resp_bytes": 100, "orig_pkts": 3,
         "resp_pkts": 2, "conn_state": "SF"},
        {"ts": 1010.0, "uid": "Cmal2", "id.orig_h": "172.30.0.30", "id.orig_p": 40001,
         "id.resp_h": "172.30.0.20", "id.resp_p": 8443, "proto": "tcp", "service": "ssl",
         "duration": 0.2, "orig_bytes": 210, "resp_bytes": 100, "orig_pkts": 3,
         "resp_pkts": 2, "conn_state": "SF"},
        {"ts": 1018.0, "uid": "Cmal3", "id.orig_h": "172.30.0.30", "id.orig_p": 40002,
         "id.resp_h": "172.30.0.20", "id.resp_p": 8443, "proto": "tcp", "service": "ssl",
         "duration": 0.2, "orig_bytes": 205, "resp_bytes": 100, "orig_pkts": 3,
         "resp_pkts": 2, "conn_state": "SF"},
    ]
    dns = [{"ts": 1001.0, "uid": "Cbenign2", "query": "svc1.corp.internal",
            "qtype_name": "A", "rcode_name": "NOERROR"}]
    ssl = [{"ts": 1000.0, "uid": "Cbenign1", "server_name": "updates.corp.internal",
            "version": "TLSv1.3"},
           {"ts": 1002.0, "uid": "Cmal1", "server_name": None, "version": "TLSv1.3"}]
    (d / "conn.log").write_text("\n".join(json.dumps(x) for x in conn))
    (d / "dns.log").write_text("\n".join(json.dumps(x) for x in dns))
    (d / "ssl.log").write_text("\n".join(json.dumps(x) for x in ssl))


def test_full_pipeline(tmp_path):
    zdir = tmp_path / "zeek"
    zdir.mkdir()
    _write_fixture(zdir)
    # run-log marks the three implant beacons malicious
    runlog = tmp_path / "run.jsonl"
    runlog.write_text("\n".join(json.dumps({
        "ts_utc": __import__("datetime").datetime.fromtimestamp(
            ts, __import__("datetime").timezone.utc).isoformat(),
        "src_ip": "172.30.0.30", "dst_ip": "172.30.0.20", "dst_port": 8443,
        "proto": "tcp", "state": "BEACON",
        "mitre": "T1071.001"}) for ts in (1002.0, 1010.0, 1018.0)))

    flows = load_flows(zdir)
    assert len(flows) == 5
    assert flows[0]["ssl"] and flows[0]["ssl"][0]["server_name"] == "updates.corp.internal"

    windows = make_windows(flows, INTERNAL, pcap="run_01.pcap")
    # two internal hosts, all flows in bucket 16 -> two windows
    hosts = sorted(w["host"] for w in windows)
    assert hosts == ["172.30.0.30", "172.30.0.40"]

    by_host = {w["host"]: w for w in windows}
    mal = by_host["172.30.0.30"]
    ben = by_host["172.30.0.40"]

    mal_lbl = window_label([label_flow(f, load_runlog(runlog)) for f in mal["flows"]])
    ben_lbl = window_label([label_flow(f, load_runlog(runlog)) for f in ben["flows"]])
    assert mal_lbl == ("MALICIOUS", "T1071.001")
    assert ben_lbl == ("BENIGN", None)

    # Source disambiguation: a benign flow to the same dst/port/time as a malicious
    # run-log entry but from a different host must NOT be labelled malicious.
    benign_collision = {"orig_h": "172.30.0.40", "resp_h": "172.30.0.20", "resp_p": 8443,
                        "proto": "tcp", "ts": 1002.0}
    assert label_flow(benign_collision, load_runlog(runlog)) is None

    feats = compute_features(mal["flows"])
    assert feats["flow_count"] == 3
    assert feats["dominant_proto"] == "tcp"
    # three beacons ~15s apart -> low coefficient of variation
    assert feats["iat_cv"] < 0.2
    assert feats["tls_missing_sni_ratio"] == 1.0  # the one ssl record has no SNI

    out = tmp_path / "windows.jsonl"
    n = build("run_01.pcap", str(runlog), ",".join(INTERNAL), str(out), zeek_dir=str(zdir))
    assert n == 2
    rows = [json.loads(l) for l in out.read_text().splitlines()]
    labels = {r["host"]: r["label"] for r in rows}
    assert labels["172.30.0.30"] == "MALICIOUS"
    # raw C2 IP and domains must not leak into the serialized text
    mal_row = next(r for r in rows if r["host"] == "172.30.0.30")
    assert "172.30.0.20" not in mal_row["serialized_text"]
    assert "EXTERNAL_IP" in mal_row["serialized_text"] or "INTERNAL_HOST" in mal_row["serialized_text"]
    ben_row = next(r for r in rows if r["host"] == "172.30.0.40")
    assert "updates.corp.internal" not in ben_row["serialized_text"]
    assert (tmp_path / "forensics").exists()
