# Two-Stage ML Network Threat Detector

Calibrated LightGBM triage plus a fine-tuned LLM (Inkling-2-Mini) for multi-stage C2 and exfiltration detection on Zeek network telemetry. Includes an isolated attack lab, an evaluation suite with evasion tests and a SOC-style replay dashboard.

> Portfolio project. Offline pipeline with a replay demo, not a production NIDS. See [Limitations](#limitations).

<!-- TODO: dashboard GIF -->

## Architecture

```
PCAP ──> Zeek ──> 60 s windows ──> sanitize ──> Stage 1: LightGBM (calibrated)
                                                   │
                         BENIGN <── p < tau_low    │    p > tau_high ──> MALICIOUS
                                                   │
                                            ESCALATE (+ heuristics)
                                                   │
                                     Stage 2: Inkling-2-Mini LoRA
                                     JSON: verdict, MITRE ID, evidence
                                                   │
                                      SQLite ──> FastAPI ──> Streamlit
```

## Repository layout

| Path | Contents |
|---|---|
| `lab/` | Docker attack lab: target, C2 server, scripted implant, bridge capture |
| `pipeline/` | Zeek runner, labelling, windowing, sanitization, features |
| `model/stage1/` | LightGBM training, calibration, gating |
| `model/stage2/` | SFT data builder, Tinker training, inference, reward verifiers |
| `dashboard/` | SQLite schema, FastAPI orchestrator, Streamlit app |
| `configs/` | Experiment configs |
| `tests/` | Unit tests |
| `docs/PROJECT_PLAN.md` | Full design and milestones |

## Quickstart

```bash
brew install zeek libomp uv && brew install --cask orbstack
uv sync
make lab        # run attack lab, write PCAPs to data/pcaps/
make windows    # Zeek + labels + sanitized windows
make stage1     # train and calibrate LightGBM
make demo       # API + dashboard on http://127.0.0.1:8501
```

## Results

<!-- Filled only from reports/ produced by logged runs. -->

| Config | PR-AUC | Recall @ 1% FPR | Gate miss rate |
|---|---|---|---|
| Stage 1 alone | TBD | TBD | TBD |
| + LightGBM on escalated | TBD | TBD | TBD |
| + few-shot LLM | TBD | TBD | TBD |
| + SFT LLM | TBD | TBD | TBD |

## Security considerations

- Attacker-controlled strings (SNI, DNS names, User-Agent) are replaced with structural descriptors before reaching the LLM, closing the prompt-injection channel. Tested in `tests/`.
- Lab runs on an internal Docker network. The implant is scripted, lab-only and targets hardcoded lab addresses.

## Limitations

- Mostly synthetic traffic from one implant family.
- 60 s windows miss slow, multi-day campaigns.
- Encrypted Client Hello would hide SNI features.
- SFT reasoning text is templated from features.

## Datasets and credits

CIC-IDS2017 (Canadian Institute for Cybersecurity, UNB), CTU-13 (Stratosphere Lab, CTU Prague). Derived data is not redistributed.
