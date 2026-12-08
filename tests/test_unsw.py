"""UNSW-NB15 loader + window labelling: robust cell parsing (BOM, hex ports, '-'),
IP validation, attack_cat -> window label/MITRE/evidence, and end-to-end build on a tiny
synthetic headerless CSV (49 columns)."""
import json

from pipeline.unsw import _int, _window_label, build, row_to_flow

N = 49


def _row(**kw):
    r = ["0"] * N
    r[0] = kw.get("srcip", "175.45.176.1")      # attacker (external)
    r[1] = kw.get("sport", "1234")
    r[2] = kw.get("dstip", "149.171.126.10")    # victim (internal)
    r[3] = kw.get("dsport", "80")
    r[4] = kw.get("proto", "tcp")
    r[5] = kw.get("state", "FIN")
    r[6] = kw.get("dur", "0.5")
    r[7] = kw.get("sbytes", "200")
    r[8] = kw.get("dbytes", "300")
    r[13] = kw.get("service", "http")
    r[16] = kw.get("spkts", "4")
    r[17] = kw.get("dpkts", "6")
    r[28] = kw.get("stime", "1421927414")
    r[47] = kw.get("attack_cat", "")
    r[48] = kw.get("label", "0")
    return r


def test_int_parses_hex_dash_and_bom():
    assert _int("80") == 80
    assert _int("0x1f") == 31          # hex port
    assert _int("-") == 0 and _int("") == 0


def test_row_to_flow_bom_and_fields():
    r = _row(srcip="﻿175.45.176.1", attack_cat="Exploits", label="1")
    f = row_to_flow(r, 0)
    assert f["orig_h"] == "175.45.176.1"        # BOM stripped
    assert f["resp_h"] == "149.171.126.10" and f["resp_p"] == 80
    assert f["proto"] == "tcp" and f["service"] == "http"
    assert f["_label"] == 1 and f["_attack_cat"] == "Exploits"
    assert f["dns"] == [] and f["ssl"] == []     # UNSW has no DNS/TLS detail


def test_row_to_flow_rejects_bad_ip():
    assert row_to_flow(_row(srcip="not-an-ip"), 0) is None
    assert row_to_flow(["too", "few"], 0) is None


def test_window_label_benign_malicious_mixed():
    benign = [row_to_flow(_row(), i) for i in range(2)]
    assert _window_label(benign)[0] == "BENIGN"

    mixed = [row_to_flow(_row(), 0),
             row_to_flow(_row(attack_cat="Backdoors", label="1"), 1),
             row_to_flow(_row(attack_cat="Backdoors", label="1"), 2)]
    label, mitre, mlabel, ev = _window_label(mixed)
    assert label == "MALICIOUS" and mitre == "T1133"      # Backdoors -> T1133 (new)
    assert ev == [2, 3]                                   # 1-indexed attack flows

    # all-Generic attack window: malicious but MITRE unmapped (None), not invented
    gen = [row_to_flow(_row(attack_cat="Generic", label="1"), 0)]
    lab2, mitre2, _m, ev2 = _window_label(gen)
    assert lab2 == "MALICIOUS" and mitre2 is None and ev2 == [1]


def test_build_end_to_end(tmp_path):
    csv = tmp_path / "u.csv"
    rows = [_row(stime="1421927414"),                                   # benign
            _row(stime="1421927415", attack_cat="Exploits", label="1"),  # attack, same minute
            _row(stime="1421927500", attack_cat="Shellcode", label="1")] # attack, next minute
    csv.write_text("\n".join(",".join(r) for r in rows))
    out = tmp_path / "w.jsonl"
    summary = build(str(csv), str(out), internal_net="149.171.126.0/24")
    recs = [json.loads(l) for l in out.read_text().splitlines()]
    assert summary["windows"] == len(recs) and summary["malicious_windows"] >= 1
    mal = [r for r in recs if r["label"] == "MALICIOUS"]
    assert any(r["mitre"] in ("T1190", "T1203") for r in mal)           # mapped techniques
    for r in recs:                                                       # record schema
        assert {"window_id", "host", "start_ts", "label", "mitre",
                "evidence_flows", "features", "serialized_text"} <= set(r)
