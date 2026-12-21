"""Serialize a flow window into tokenized flow-line text for Stage-2 inference."""
from __future__ import annotations

from .sanitize import WindowTokenizer


def _collapse(pairs, cap: int = 10) -> list[str]:
    """Collapse repeated (key, value) record pairs into 'key xN' + value, capped at `cap` distinct.

    mDNS/NetBIOS flows can repeat an identical query hundreds of times in one 60 s window,
    which otherwise explodes the prompt and risks truncating the real content.
    """
    seen: dict[tuple[str, str], int] = {}
    for a, b in pairs:
        seen[(a, b)] = seen.get((a, b), 0) + 1
    out: list[str] = []
    for i, ((a, b), c) in enumerate(seen.items()):
        if i >= cap:
            out.append(f"...(+{len(seen) - cap} more)")
            break
        out.append(f"{a} x{c}" if c > 1 else a)
        out.append(b)
    return out


def serialize_window(window: dict, internal_cidrs: list[str]) -> tuple[str, dict]:
    """Return (serialized_text, forensics_map) for one window."""
    tok = WindowTokenizer(internal_cidrs)
    flows = sorted(window["flows"], key=lambda f: f["ts"])  # non-negative, ordered time offsets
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
        parts += _collapse(
            (f"QUERY={tok.domain(str(d.get('query', '')))}", f"RCODE={d.get('rcode_name', '-')}")
            for d in f["dns"]
        )
        parts += _collapse(
            (f"SNI={tok.domain(s.get('server_name')) if s.get('server_name') else 'MISSING'}",
             f"TLS_VER={s.get('version', '-')}")
            for s in f["ssl"]
        )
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
