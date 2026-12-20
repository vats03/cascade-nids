---
title: cascade-nids Detection Explorer
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: static
pinned: false
---

# cascade-nids — Interactive Detection Explorer

A fully static, **pre-recorded** demo of the two-stage NIDS cascade. Pick a network
session or a MITRE technique and see the real recorded Tier-0 / Tier-1 / Tier-2
decision: the Stage-1 gate probability and routing, and (for escalated sessions)
the fine-tuned LLM's verdict, MITRE attribution, evidence flows, and reasoning.

Nothing is computed live in the browser. Every result in `data.json` is copied
from an actual cascade run (`model/cascade.py`) over CIC-IDS2017 (Wednesday,
held-out day). No model, no API key, no server, no websocket.

## Files

| File | Purpose |
| --- | --- |
| `index.html` / `style.css` / `app.js` | The static single-page app (no dependencies) |
| `data.json` | Pre-recorded sessions + summary + MITRE map (generated) |
| `build_demo_data.py` | Regenerates `data.json` from `dashboard/demo_events.json` |

## Run locally

Serve over HTTP (not `file://`, so `fetch()` works):

```bash
cd demo
python3 -m http.server 8000
# open http://localhost:8000
```

## Regenerate the data

```bash
python3 demo/build_demo_data.py
```

## Deploy

**Hugging Face Space (static) — mirrors the `.hf.space` reference:**
Create a new Space with **SDK = Static**, then put the contents of this `demo/`
folder (`index.html`, `style.css`, `app.js`, `data.json`, and this `README.md`)
at the Space root. The YAML front matter above is the Space config; HF serves
`index.html` automatically.

**GitHub Pages:** publish this `demo/` folder (via a Pages GitHub Action, or by
copying it to a `gh-pages` branch root). The `.nojekyll` file keeps Pages from
running Jekyll on the front matter.
