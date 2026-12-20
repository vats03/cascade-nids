# Two-Stage ML Network Threat Detector

[![Tests](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/vats03/770f57456cb2912708094ccd78344f04/raw/pytest.json)](https://github.com/vats03/cascade-nids/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11-blue)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Calibrated LightGBM triage paired with a fine-tuned LLM (`Inkling-2-Mini`) for C2, exfiltration, and multi-stage attack detection on Zeek flow telemetry. Operates on flow headers and metadata only (no packet payload), supporting encrypted traffic.

Offline detection pipeline with a Streamlit replay dashboard. See [Limitations](#limitations) and [RESULTS.md](RESULTS.md).

**Interactive demo:** [`demo/`](demo/) is a static, pre-recorded Detection Explorer — pick a MITRE technique or network session and see the real recorded Tier-0/1/2 cascade decision, LLM reasoning, and evidence flows. No server or model (deployable as a static Hugging Face Space or GitHub Pages).

## Architecture

```text
PCAP ──> Zeek (flow headers/metadata) ──> 60 s per-host windows ──> sanitize
                                                      │
   Tier 0: Suricata ET-Open (offline) ───────────────▶│  (optional signature + MITRE enrichment)
                                                      ▼
                                   Tier 1: LightGBM (calibrated) + gate
                           cleared BENIGN ◀── p < tau_low and no heuristic
                                   escalate ── p >= tau_low, or a heuristic fires
                                                      ▼
                                   Tier 2: Inkling-2-Mini LoRA (hosted Tinker sampler)
                                   JSON: verdict, MITRE technique, evidence flows, severity
                                                      ▼
                     dashboard/build_events.py ──> demo_events.json (or SQLite) ──> Streamlit UI
```

Stage 1 uses 19 flow-header features. Stage 2 reads serialized flow sequences with IPs replaced by positional tokens and SNI/DNS strings replaced by structural descriptors. `model/cascade.py` runs the chain end to end.

## Repository layout

| Path | Contents |
| --- | --- |
| `lab/` | Docker attack lab: target, C2 server, scripted implant, bridge capture |
| `pipeline/` | Zeek runner, labelling, windowing, sanitization, features, Suricata (Tier 0), UNSW-NB15 loader |
| `model/stage1/` | LightGBM training, isotonic calibration, gating |
| `model/stage2/` | SFT/GRPO training on Tinker, inference, reward verifiers, combined-dataset builders |
| `model/cascade.py` | End-to-end runner: PCAP/windows -> all tiers -> per-window verdicts |
| `scripts/` | Latency benchmark, evasion + leakage audit, LLM-vs-tree ablation, prompt-injection check |
| `dashboard/` | Event builder, recorded demo feed (`demo_events.json`), SQLite schema, Streamlit replay app, health endpoint |
| `demo/` | Static, pre-recorded Detection Explorer (HTML/JS + generated `data.json`) |
| `tests/` | Unit tests (54) |
| `docs/`, `RESULTS.md` | Architecture, setup, taxonomy, training guide, and evaluation results |

## Quickstart

```bash
uv sync
uv run pytest

# End-to-end offline cascade (Tiers 0-1 only, skips Stage-2 LLM):
uv run python -m model.cascade --windows data/windows_cic/wednesday.jsonl --no-stage2

# Full cascade on a PCAP (Zeek runs locally; Stage 2 uses a Tinker sampler):
uv run python -m model.cascade --pcap data/pcaps/run_01.pcap --internal-net 172.30.0.0/24 \
    --stage2-done checkpoints/sft_cicunsw_bal/sft_done.json

# Launch the Streamlit replay dashboard:
make demo
```

Training (requires a Tinker account) and lab capture setup are documented in `docs/TRAINING.md` and `docs/SETUP.md`.

## Results

Full metrics and ablations are in [RESULTS.md](RESULTS.md).

**Stage 1 (calibrated LightGBM), CIC-IDS2017:**

| Metric | In-distribution (stratified) | Cross-day (held-out Wednesday) |
| --- | --- | --- |
| PR-AUC | 0.65 | 0.10 |
| Recall @ 1% FPR | 0.28 | 0.00 |

Generic flow features do not generalize across days to unseen attack types. The Stage-1 gate clears 62-69% of windows as benign and escalates the remainder.

**Stage 2 on held-out Wednesday (escalated windows, 100-window balanced eval):**

| Stage-2 model | Verdict F1 | MITRE accuracy | Evidence-flow F1 |
| --- | --- | --- | --- |
| LightGBM on escalated (CIC) | 0.22 | 0.04 | n/a |
| LightGBM on escalated (CIC+UNSW) | 0.36 | 0.14 | n/a |
| Base LLM, 4-shot | 0.10 | 0.25* | 0.67* |
| SFT LLM (CIC, e3) | 0.99 | 0.13 | 0.89 |
| SFT LLM (CIC+UNSW, class-balanced) | 0.91 | 0.84 | 0.96 |

*\*Computed over 19% valid JSON outputs (1 of 4 valid malicious predictions for MITRE).*

- **LLM vs. second tree:** LightGBM trained on the same 19 escalated features drops to 0.12-0.22 recall on the held-out day and cannot localize evidence flows. The LLM detects unseen attacks from the flow sequence, localizes evidence flows, and attributes MITRE techniques.
- **MITRE attribution:** Accuracy increased from 0.13 to 0.84 after adding and class-balancing UNSW-NB15. Training additional epochs without balancing caused majority-class collapse (`T1190`).
- **GRPO/RLVR:** Improves an undertrained SFT policy (evidence F1 +0.10, false positives 7 -> 2), but yields no net gain once SFT saturates the reward.
- **Evasion and leakage:** Stage-1 escalation recall stays >= 0.948 under jitter, packet padding, decoy flows, DNS splitting, and low-and-slow perturbations. Zeroing any single feature keeps escalation recall in 0.945-1.00.
- **Latency:** Tier-1 gate runs at ~6.7 us/window amortized (~0.6 ms single-call); Tier-2 hosted LLM runs at ~4.3 s/window. Clearing 69% at Tier 1 reduces mean per-window latency by ~3.2x (~1.33 s/window).

## Security considerations

- Attacker-controlled strings (TLS SNI, DNS query names) are replaced with structural descriptors (`DOMAIN_k`, label count, length, first-label entropy, allowlisted TLD or `other`) before prompt construction to block prompt injection. Covered in `tests/test_prompt_injection.py`.
- All tiers read flow headers and metadata only (no packet payload).
- The attack lab runs on an internal Docker network (`internal: true`) with a scripted implant targeting hardcoded lab addresses.

## Limitations

- Trained and evaluated on CIC-IDS2017, UNSW-NB15, and synthetic Docker lab C2/beacon/exfiltration runs.
- Stage 1 does not generalize cross-day to unseen attack types; cross-day detection relies on Stage 2.
- MITRE attribution covers only techniques represented in training data.
- UNSW-NB15 maps all DoS traffic to a single `DoS` label (`T1499`), whereas CIC-IDS2017 separates volumetric DoS (`T1498`) and slow DoS (`T1499`), causing DoS-family confusion.
- Hosted LLM inference latency is seconds per window, and fixed 60 s tumbling windows miss multi-day low-and-slow campaigns.
- SFT `reasoning` text is generated from feature templates rather than human analyst writeups.

## Datasets and credits

CIC-IDS2017 (Canadian Institute for Cybersecurity, UNB) and UNSW-NB15 (Cyber Range Lab, UNSW Canberra / ACCS). Derived datasets are not redistributed.
