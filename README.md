# Two-Stage ML Network Threat Detector

Calibrated LightGBM triage plus a fine-tuned LLM (Inkling-2-Mini) for C2, exfiltration and multi-stage attack detection on Zeek flow telemetry. Works on **flow headers and metadata only** (no packet payload), so it runs on encrypted traffic. Includes an isolated attack lab, a cross-dataset MITRE evaluation, an evasion and leakage audit, a per-tier latency benchmark, and a SOC-style replay dashboard (in progress).

> Portfolio project: an offline pipeline with a replay demo, not a production NIDS. See [Limitations](#limitations). Full experiment log in [RESULTS.md](RESULTS.md) (P1-P15).

## Architecture

```
PCAP ──> Zeek (flow headers/metadata) ──> 60 s per-host windows ──> sanitize
                                                      │
   Tier 0: Suricata ET-Open  ───────────────────────▶│  (optional signature + MITRE enrichment)
                                                      ▼
                                   Tier 1: LightGBM (calibrated) + gate
                           cleared BENIGN ◀── p < tau_low and no heuristic
                                   escalate ── p >= tau_low, or a heuristic fires
                                                      ▼
                                   Tier 2: Inkling-2-Mini LoRA (only on escalated windows)
                                   JSON: verdict, MITRE technique, evidence flows, severity
                                                      ▼
                             SQLite ──> FastAPI ──> Streamlit replay dashboard (in progress)
```

No tier reads packet payload: Stage 1 uses flow-header-derived features, Stage 2 reads a serialized flow summary with SNI/DNS sanitized to descriptors. `model/cascade.py` runs the whole chain end to end.

## Repository layout

| Path | Contents |
|---|---|
| `lab/` | Docker attack lab: target, C2 server, scripted implant, bridge capture |
| `pipeline/` | Zeek runner, labelling, windowing, sanitization, features, Suricata (Tier 0), UNSW-NB15 loader |
| `model/stage1/` | LightGBM training, calibration, gating |
| `model/stage2/` | SFT/GRPO training on Tinker, inference, reward verifiers, combined-dataset builders |
| `model/cascade.py` | End-to-end runner: PCAP/windows -> all tiers -> per-window verdicts |
| `scripts/` | Latency benchmark, evasion + leakage audit, LLM-vs-tree ablation |
| `dashboard/` | SQLite schema, FastAPI orchestrator, Streamlit app (in progress) |
| `tests/` | Unit tests (47) |
| `docs/`, `RESULTS.md` | Design, training guide, taxonomy; full experiment log |

## Quickstart

```bash
uv sync
uv run pytest                      # 47 tests

# End-to-end, offline, no account needed (routes with Tiers 0-1, skips the LLM):
uv run python -m model.cascade --windows data/windows_cic/wednesday.jsonl --no-stage2

# Full cascade on a PCAP (Zeek runs locally; Stage 2 uses a Tinker sampler):
uv run python -m model.cascade --pcap data/pcaps/run_01.pcap --internal-net 172.30.0.0/24 \
    --stage2-done checkpoints/sft_cicunsw_bal/sft_done.json
```

Training the models (Tinker account) and the attack lab are documented in `docs/TRAINING.md` and `docs/SETUP.md`. The replay dashboard (`make demo`) is in progress.

## Results

Numbers below are from logged runs; see [RESULTS.md](RESULTS.md) for the full P1-P15 log and caveats.

**Stage 1 (calibrated LightGBM), CIC-IDS2017:**

| | In-distribution | Cross-day (held-out attacks) |
|---|---|---|
| PR-AUC | 0.65 | 0.10 |
| Recall @ 1% FPR | 0.28 | 0.00 |

The cross-day collapse is the point: generic flow features do not generalize to unseen attack types, which is what motivates Stage 2. The gate clears ~69% of windows as benign and escalates the rest.

**Stage 2 on the held-out day (escalated windows, 100-window balanced eval):**

| Stage-2 model | Verdict F1 | MITRE accuracy | Evidence-flow F1 |
|---|---|---|---|
| LightGBM on escalated (CIC) | 0.22 | 0.04 | n/a (cannot localize) |
| LightGBM on escalated (CIC+UNSW) | 0.36 | 0.14 | n/a |
| Base LLM, 4-shot | 0.10 | 0.25\* | - |
| SFT LLM (CIC) | **0.99** | 0.13 | 0.94 |
| SFT LLM (CIC+UNSW, class-balanced) | 0.91 | **0.84** | 0.96 |

\* 4-shot MITRE is 1 of 4 valid predictions (noise), on 19% valid JSON.

- **Why the LLM, not a second tree (P15):** a LightGBM on the same escalated features collapses on the held-out day (recall 0.12-0.22); the LLM generalizes by reasoning over the flow sequence and uniquely localizes evidence flows and attributes technique.
- **Closing the MITRE gap (P7-P11):** attribution rose 0.13 -> 0.84 by adding and class-balancing UNSW-NB15; balancing beat simply training longer (which caused majority-class collapse).
- **GRPO/RLVR (P8):** lifts a weak policy (evidence F1 +0.10, false positives 7 -> 2); it has nothing to add once SFT has saturated the reward.
- **Evasion + leakage (P14):** gate escalation recall stays >= 0.948 under jitter, padding, decoy flows, DNS splitting and low-and-slow; no single feature, when corrupted, collapses detection.
- **Latency (P13):** Tier-1 gate ~6.7 us/window, Tier-2 LLM ~4.3 s/window; clearing 69% at the gate cuts mean per-window latency ~3.2x.

## Security considerations

- Attacker-controlled strings (SNI, DNS names) are replaced with structural descriptors before reaching the LLM, closing the prompt-injection channel. Tested in `tests/`.
- Payload-blind by design: no tier reads packet contents, only flow headers and observable metadata.
- The lab runs on an internal Docker network; the implant is scripted, lab-only and targets hardcoded lab addresses.

## Limitations

- Primary data is public datasets (CIC-IDS2017, UNSW-NB15); the synthetic lab adds controlled C2/beacon/exfil scenarios.
- Cross-day generalization is the hard problem: Stage 1 collapses on unseen attack types and the LLM carries it.
- MITRE attribution depends on technique coverage in training; an unseen technique is unattributable until added.
- UNSW's single "DoS" category vs CIC's volumetric (T1498) and slow (T1499) DoS causes some DoS-family confusion.
- Stage-2 LLM latency is seconds per window (hosted model); 60 s windows miss slow, multi-day campaigns.
- SFT reasoning text is templated from features.

## Datasets and credits

CIC-IDS2017 (Canadian Institute for Cybersecurity, UNB) and UNSW-NB15 (Cyber Range Lab, UNSW Canberra / ACCS). Derived data is not redistributed.
