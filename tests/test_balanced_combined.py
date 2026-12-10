"""Technique-balanced combined builder: per-technique cap prevents majority-class dominance,
and UNSW eval windows are excluded (leakage-free)."""
import json

from model.stage2.build_balanced_combined import build


def _ex(user, verdict, mitre):
    gold = {"verdict": verdict, "severity": "HIGH" if verdict == "MALICIOUS" else "LOW",
            "attack_tier": "MULTI_STAGE_C2" if verdict == "MALICIOUS" else "NONE",
            "mitre_technique": mitre, "evidence_flows": [1] if verdict == "MALICIOUS" else [],
            "reasoning": "r"}
    return {"messages": [{"role": "system", "content": "s"},
                         {"role": "user", "content": user},
                         {"role": "assistant", "content": json.dumps(gold)}],
            "label": verdict}


def _write(path, rows):
    path.write_text("\n".join(json.dumps(r) for r in rows))
    return str(path)


def test_caps_each_technique_and_excludes(tmp_path):
    # CIC: 10x T1190 malicious + 5 benign
    cic = _write(tmp_path / "cic.jsonl",
                 [_ex(f"cic-mal-{i}", "MALICIOUS", "T1190") for i in range(10)]
                 + [_ex(f"cic-ben-{i}", "BENIGN", None) for i in range(5)])
    # UNSW: 20x T1190 (dominant) + 3x T1499 + 4 benign, one of which is held out
    unsw_rows = ([_ex(f"unsw-exploit-{i}", "MALICIOUS", "T1190") for i in range(20)]
                 + [_ex(f"unsw-fuzz-{i}", "MALICIOUS", "T1499") for i in range(3)]
                 + [_ex(f"unsw-ben-{i}", "BENIGN", None) for i in range(4)])
    unsw = _write(tmp_path / "unsw.jsonl", unsw_rows)
    # exclude one specific UNSW window by its user text
    excl = _write(tmp_path / "excl.jsonl", [unsw_rows[0]])   # unsw-exploit-0

    out = tmp_path / "bal.jsonl"
    summary = build(cic, unsw, str(excl), str(out), cap=4, benign_total=6, seed=1)

    # T1190 had 10 (cic) + 19 (unsw after exclude) = 29 available, capped to 4
    assert summary["malicious_by_technique"]["T1190"] == 4
    assert summary["malicious_by_technique"]["T1499"] == 3     # only 3 available, under cap
    assert summary["benign"] == 6                              # 5 cic + 4 unsw = 9, capped to 6

    rows = [json.loads(l) for l in out.read_text().splitlines()]
    users = {r["messages"][1]["content"] for r in rows}
    assert "unsw-exploit-0" not in users                       # excluded window absent
    # majority class no longer dominates: T1190 is not more than half the malicious
    mal = [r for r in rows if r["label"] == "MALICIOUS"]
    t1190 = [r for r in mal if json.loads(r["messages"][2]["content"])["mitre_technique"] == "T1190"]
    assert len(t1190) <= len(mal) / 2 + 1
