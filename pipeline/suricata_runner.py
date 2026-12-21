"""Run Suricata offline on a PCAP and aggregate alerts onto 60 s host windows."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_DECODER_CATEGORIES = {"Generic Protocol Command Decode"}


def default_rules() -> str | None:
    """Return the first existing ET Open rules path across macOS and Linux layouts."""
    for p in ("/opt/homebrew/var/lib/suricata/rules/suricata.rules",
              "/usr/local/var/lib/suricata/rules/suricata.rules",
              "/var/lib/suricata/rules/suricata.rules"):
        if os.path.exists(p):
            return p
    return None


def run_suricata(pcap: str, out_dir: str, rules: str | None = None) -> Path:
    """Run Suricata offline on pcap, write logs to out_dir, and return the eve.json path."""
    if shutil.which("suricata") is None:
        raise RuntimeError("suricata not found on PATH")
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    cmd = ["suricata", "-r", pcap, "-l", out_dir, "-k", "none"]
    rules = rules or default_rules()
    if rules:
        cmd += ["-S", rules]
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"suricata failed (exit {proc.returncode}): {(proc.stderr or '').strip()[-500:]}")
    eve = Path(out_dir) / "eve.json"
    if not eve.exists():
        raise RuntimeError(f"suricata produced no eve.json in {out_dir}")
    return eve


def _mitre_techniques(metadata) -> list[str]:
    """Extract unique MITRE technique IDs from a Suricata alert metadata dict or list."""
    found: list[str] = []
    if isinstance(metadata, dict):
        for key in ("mitre_technique_id", "mitre_technique"):
            for v in metadata.get(key, []) or []:
                found += re.findall(r"T\d{4}(?:\.\d{3})?", str(v))
    elif isinstance(metadata, list):
        for item in metadata:
            m = re.match(r"\s*mitre_technique_id\s+(T\d{4}(?:\.\d{3})?)", str(item))
            if m:
                found.append(m.group(1))
    seen, out = set(), []
    for t in found:
        if _TECH_RE.match(t) and t not in seen:
            seen.add(t)
            out.append(t)
    return out


def parse_alerts(eve_path: str, drop_noise: bool = True) -> list[dict]:
    """Parse alert records from eve.json, optionally filtering decoder/stream noise."""
    alerts = []
    for line in Path(eve_path).read_text().splitlines():
        if not line.strip():
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if e.get("event_type") != "alert":
            continue
        a = e.get("alert", {})
        sig = a.get("signature", "")
        if drop_noise and (a.get("category") in _DECODER_CATEGORIES
                           or sig.startswith("SURICATA ")):
            continue
        alerts.append({
            "ts": e.get("timestamp"),
            "src_ip": e.get("src_ip"),
            "dest_ip": e.get("dest_ip"),
            "signature": sig,
            "signature_id": a.get("signature_id"),
            "category": a.get("category"),
            "severity": a.get("severity"),
            "mitre_techniques": _mitre_techniques(a.get("metadata")),
        })
    return alerts


def _epoch(ts: str) -> float:
    from datetime import datetime
    return datetime.fromisoformat(ts).timestamp()


def _internal_host(src: str, dest: str, nets) -> str | None:
    for ip in (src, dest):
        try:
            if ip and any(ipaddress.ip_address(ip) in n for n in nets):
                return ip
        except ValueError:
            continue
    return None


def windowize_alerts(alerts: list[dict], internal_cidrs: list[str],
                     window_s: int = 60) -> dict[tuple[str, int], dict]:
    """Aggregate alerts onto (internal_host, start_ts) buckets matching pipeline/windowing.py."""
    nets = [ipaddress.ip_network(c) for c in internal_cidrs]
    out: dict[tuple[str, int], dict] = {}
    for a in alerts:
        if not a.get("ts"):
            continue
        host = _internal_host(a.get("src_ip"), a.get("dest_ip"), nets)
        if host is None:
            continue
        start_ts = int(_epoch(a["ts"]) // window_s) * window_s
        agg = out.setdefault((host, start_ts), {
            "n_alerts": 0, "max_severity": None,
            "signatures": {}, "categories": set(), "mitre_techniques": set(),
        })
        agg["n_alerts"] += 1
        sev = a.get("severity")
        if sev is not None:
            agg["max_severity"] = sev if agg["max_severity"] is None else min(agg["max_severity"], sev)
        agg["signatures"][a["signature"]] = agg["signatures"].get(a["signature"], 0) + 1
        if a.get("category"):
            agg["categories"].add(a["category"])
        agg["mitre_techniques"].update(a.get("mitre_techniques", []))
    for agg in out.values():
        agg["categories"] = sorted(agg["categories"])
        agg["mitre_techniques"] = sorted(agg["mitre_techniques"])
        agg["signatures"] = dict(sorted(agg["signatures"].items(), key=lambda kv: -kv[1]))
    return out


def enrich_windows(windows: list[dict], alert_windows: dict[tuple[str, int], dict]) -> int:
    """Attach a suricata alert summary to each window by (host, start_ts); return count with alerts."""
    hit = 0
    for w in windows:
        key = (w.get("host"), int(w.get("start_ts", -1)))
        agg = alert_windows.get(key)
        if agg:
            w["suricata"] = agg
            hit += 1
        else:
            w["suricata"] = {"n_alerts": 0, "max_severity": None, "signatures": {},
                             "categories": [], "mitre_techniques": []}
    return hit


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--pcap", required=True)
    p.add_argument("--internal-net", action="append", required=True, help="internal CIDR(s); repeatable")
    p.add_argument("--out-dir", default=None, help="suricata log dir (temp if unset)")
    p.add_argument("--rules", default=None, help="rules file (default: ET Open if found)")
    p.add_argument("--windows", default=None, help="windows.jsonl to enrich by (host,start_ts)")
    p.add_argument("--enrich-out", default=None, help="write enriched windows here")
    p.add_argument("--summary-out", default=None, help="write per-window alert summary json")
    p.add_argument("--keep-noise", action="store_true", help="keep decoder/stream events")
    a = p.parse_args()

    import contextlib
    import tempfile
    with contextlib.ExitStack() as stack:
        out_dir = a.out_dir or stack.enter_context(tempfile.TemporaryDirectory(prefix="suri_"))
        eve = run_suricata(a.pcap, out_dir, a.rules)
        alerts = parse_alerts(str(eve), drop_noise=not a.keep_noise)
        aw = windowize_alerts(alerts, a.internal_net)
        n_tech = sorted({t for agg in aw.values() for t in agg["mitre_techniques"]})
        print(json.dumps({
            "pcap": a.pcap, "alerts": len(alerts), "alert_windows": len(aw),
            "mitre_techniques": n_tech,
        }))
        if a.summary_out:
            Path(a.summary_out).write_text(json.dumps(
                {f"{h}|{ts}": agg for (h, ts), agg in aw.items()}, indent=2))
        if a.windows and a.enrich_out:
            windows = [json.loads(l) for l in Path(a.windows).read_text().splitlines() if l.strip()]
            hit = enrich_windows(windows, aw)
            with open(a.enrich_out, "w") as fh:
                for w in windows:
                    fh.write(json.dumps(w) + "\n")
            print(json.dumps({"enriched_windows": len(windows), "with_alerts": hit}))


if __name__ == "__main__":
    main()
