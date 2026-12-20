# cascade-nids: Interactive Detection Explorer

Static replay demo of the two-stage NIDS cascade. Pick a network session or a
MITRE technique to inspect the Tier-0 / Tier-1 / Tier-2 decision: Stage-1 gate
probability and routing, plus the fine-tuned LLM's verdict, MITRE attribution,
evidence flows, and reasoning for escalated sessions.

All results in `data.json` are exported from a cascade run (`model/cascade.py`)
over CIC-IDS2017 (Wednesday, held-out day).

## Files

| File | Purpose |
| --- | --- |
| `index.html` / `style.css` / `app.js` | Static single-page app (no dependencies) |
| `data.json` | Recorded sessions, summary metrics, and MITRE map (generated) |
| `build_demo_data.py` | Regenerates `data.json` from `dashboard/demo_events.json` |
| `streamlit_app.py` / `requirements.txt` | Streamlit Community Cloud wrapper |

## Regenerate the data

```bash
python3 demo/build_demo_data.py
