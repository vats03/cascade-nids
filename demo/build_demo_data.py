"""Build demo/data.json from demo/demo_events.json.

Usage: python3 demo/build_demo_data.py
"""

import collections
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = pathlib.Path(__file__).resolve().parent / "demo_events.json"
EVALS = pathlib.Path(__file__).resolve().parent / "evals.json"
OUT = ROOT / "demo" / "data.json"

# Public MITRE ATT&CK names/tactics (attack.mitre.org).
TECH = {
    "T1071.001": ("Application Layer Protocol: Web Protocols", "Command & Control"),
    "T1071.004": ("Application Layer Protocol: DNS", "Command & Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1498": ("Network Denial of Service", "Impact"),
    "T1499": ("Endpoint Denial of Service", "Impact"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1133": ("External Remote Services", "Initial Access"),
    "T1203": ("Exploitation for Client Execution", "Execution"),
    "T1210": ("Exploitation of Remote Services", "Lateral Movement"),
}


def tech_obj(tid):
    if not tid:
        return None
    name, tactic = TECH.get(tid, (tid, "Unknown"))
    base, _, sub = tid.partition(".")
    url = f"https://attack.mitre.org/techniques/{base}" + (f"/{sub}" if sub else "")
    return {"id": tid, "name": name, "tactic": tactic, "url": url}


def _as_list(v):
    """Normalize a field that may be a str, list, or None into a list[str]."""
    if v is None:
        return []
    return [v] if isinstance(v, str) else list(v)


def main() -> None:
    ev = json.loads(SRC.read_text())
    sessions = []
    for e in ev:
        s2 = json.loads(e["stage2_json"]) if e.get("stage2_json") else None
        sessions.append({
            "id": e["window_id"],
            "time": e["window_start_utc"],
            "host": e["host_ip"],
            "verdict": e["verdict"],
            "severity": e["severity"],
            "attack_tier": e["attack_tier"],
            "mitre": tech_obj(e["mitre_technique_id"]),
            "decided_by": e["decided_by"],
            "stage1_prob": e["stage1_prob"],
            "override": e["override_name"],
            "stage2": ({"verdict": s2.get("verdict"), "severity": s2.get("severity"),
                        "attack_tier": s2.get("attack_tier"), "mitre": s2.get("mitre_technique"),
                        "evidence_flows": s2.get("evidence_flows", []),
                        "reasoning": s2.get("reasoning")} if s2 else None),
            "suricata": e["suricata_signatures"] or {},
            "mitigation": e["mitigation_action"],
            "latency_ms": e["latency_ms"],
            "evidence_flows": e["evidence_flows"] or [],
            "owasp": _as_list(e["owasp_web"]), "cve": _as_list(e["cve"]),
            "window_text": e["serialized_text"],
        })

    order = {"MALICIOUS": 0, "BENIGN": 1}
    sessions.sort(key=lambda s: (order.get(s["verdict"], 2),
                                 s["mitre"]["id"] if s["mitre"] else "~", s["time"]))

    by_tech = collections.Counter(s["mitre"]["id"] for s in sessions if s["mitre"])
    summary = {
        "total": len(sessions),
        "benign": sum(s["verdict"] == "BENIGN" for s in sessions),
        "malicious": sum(s["verdict"] == "MALICIOUS" for s in sessions),
        "cleared_stage1": sum(s["decided_by"] == "STAGE1" for s in sessions),
        "escalated_stage2": sum(s["decided_by"] == "STAGE2" for s in sessions),
        "by_technique": dict(by_tech),
    }

    featured = [
        {"id": "win_6d238f608236", "label": "C2 · high-confidence", "note": "High-confidence web C2 on the Friday botnet day (T1071.001), gate p=1.00."},
        {"id": "win_2f3afe36d0c9", "label": "Slowloris DoS", "note": "Slowloris / endpoint DoS (T1499) on the Wednesday DoS day; all 40 flows malicious."},
        {"id": "win_eec6b7cd2dfa", "label": "Brute force", "note": "Credential brute force (T1110) on the Tuesday brute-force day, 40/40 flows."},
        {"id": "win_36264b06bc6f", "label": "Port scan", "note": "Active scanning / recon (T1595)."},
        {"id": "win_4e57dc09bcbd", "label": "Debatable flag", "note": "A hard case: Stage-1 nearly cleared this (p=0.006); the LLM flagged flows 3-6 as web C2 (T1071.001), but they are failed TCP:443 attempts (STATE=S0, 0 bytes) consistent with SYN retransmits, on a day with no C2 ground truth. A likely false positive, shown for analyst review rather than as a catch."},
    ]
    ids = {s["id"] for s in sessions}
    featured = [f for f in featured if f["id"] in ids]

    about = {
        "dataset": "CIC-IDS2017 (Wednesday, held-out day). Internal IPs shown are from the public research dataset.",
        "note": "Recorded decisions from a cascade run (model/cascade.py).",
        "latency": {"stage1_gate_ms": 0.6, "stage2_llm_ms": 4300.0},
        "sanitization": "The model input replaces hosts/domains with positional tokens (INTERNAL_HOST_k) and structural descriptors (DOMAIN_k(labels,len,ent,tld)); raw identifiers never reach the LLM.",
    }

    data = {"about": about, "summary": summary,
            "techniques": {k: tech_obj(k) for k in by_tech},
            "featured": featured, "sessions": sessions}

    # Aggregate evaluation tables for the Results dashboard tab. The numbers in
    # evals.json mirror RESULTS.md and reports/*.json (logged held-out runs); this
    # step only carries them into data.json so the static app and the Streamlit
    # wrapper (which inlines data.json) both ship them.
    if EVALS.exists():
        data["evals"] = json.loads(EVALS.read_text())

    OUT.write_text(json.dumps(data, separators=(",", ":")))
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes) from {len(sessions)} sessions"
          + (" (+evals)" if EVALS.exists() else ""))


if __name__ == "__main__":
    main()
