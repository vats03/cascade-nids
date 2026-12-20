# cascade-nids: Interactive Detection Explorer

Static replay demo of the two-stage NIDS cascade. Pick a network session or a
MITRE technique to inspect the Tier-0 / Tier-1 / Tier-2 decision: Stage-1 gate
probability and routing, plus the fine-tuned LLM's verdict, MITRE attribution,
evidence flows, and reasoning for escalated sessions.

All results in `data.json` are exported from a cascade run (`model/cascade.py`)
over held-out CIC-IDS2017 windows spanning the capture week.

## Files

| File | Purpose |
| --- | --- |
| `index.html` / `style.css` / `app.js` | Static single-page app (no dependencies) |
| `demo_events.json` | Recorded per-window cascade decisions (source for `data.json`) |
| `data.json` | Recorded sessions, summary metrics, and MITRE map (generated) |
| `build_demo_data.py` | Regenerates `data.json` from `demo_events.json` |
| `fold_suricata.py` | Folds real Suricata (ET Open) alerts into the Tier-0 panel |
| `streamlit_app.py` / `requirements.txt` | Streamlit Community Cloud wrapper |

## Regenerate the data

```bash
python3 demo/build_demo_data.py
```

## Suricata (Tier-0) signatures

The demo ships with empty Tier-0 (`suricata_signatures: {}`) because the recorded
run tripped no ET Open rules. To populate it with **real** signature hits, run
Suricata on the CIC-IDS2017 PCAPs (on a host that has Suricata and the PCAPs), then
fold the result in. The demo windows span the whole capture week, so run each day:

```bash
suricata-update                        # fetch the ET Open ruleset once
# per CIC day PCAP, write a per-window alert summary (CIC internal net is 192.168.10.0/24):
uv run python -m pipeline.suricata_runner --pcap Monday.pcap \
    --internal-net 192.168.10.0/24 --summary-out suri_mon.json
# ... repeat for Tuesday..Friday ...

# fold the real alerts into the demo and regenerate data.json:
python3 demo/fold_suricata.py \
    --summary suri_mon.json --summary suri_tue.json --summary suri_wed.json \
    --summary suri_thu.json --summary suri_fri.json
```

The join is by host + 60 s window start. A window with no alert is left empty —
nothing is fabricated. Commit `demo/demo_events.json` and `demo/data.json`, and the
live app shows real Tier-0 signature hits on redeploy.
