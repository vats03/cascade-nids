"""Serialize a window into the compact flow-line text the Tier-2 LLM reads.

Raw IPs and domains never appear: they are replaced with tokens/descriptors by the
WindowTokenizer, which also closes the prompt-injection channel from attacker-controlled
SNI/DNS strings."""
from __future__ import annotations

from .sanitize import WindowTokenizer


def serialize_window(window: dict, internal_cidrs: list[str]) -> tuple[str, dict]:
    """Return (serialized_text, forensics_map) for one window."""
    tok = WindowTokenizer(internal_cidrs)
    flows = window["flows"]
    t0 = flows[0]["ts"] if flows else 0.0
    lines = [f"[WINDOW START: HOST={tok.ip(window['host'])} DURATION=60s]"]
    for i, f in enumerate(flows, 1):
        parts = [
            f"FLOW {i:02d}: +{f['ts'] - t0:05.2f}s",
            f"PROTO={f['proto'].upper()}",
            f"DST={tok.ip(f['resp_h'])}:{f['resp_p']}",
            f"SERVICE={f['service'] or '-'}",
            f"STATE={f['conn_state'] or '-'}",
            f"BYTES_OUT={f['orig_bytes']}",
            f"BYTES_IN={f['resp_bytes']}",
        ]
        for d in f["dns"]:
            parts.append(f"QUERY={tok.domain(str(d.get('query', '')))}")
            parts.append(f"RCODE={d.get('rcode_name', '-')}")
        for s in f["ssl"]:
            sni = s.get("server_name")
            parts.append(f"SNI={tok.domain(sni) if sni else 'MISSING'}")
            parts.append(f"TLS_VER={s.get('version', '-')}")
        lines.append(" | ".join(parts))
    lines.append("[WINDOW END]")

    forensics = {
        "window_id": window["window_id"],
        "host": window["host"],
        "start_ts": window["start_ts"],
        **tok.forensics_map(),
        "zeek_uids": [f["uid"] for f in flows],
    }
    return "\n".join(lines), forensics
