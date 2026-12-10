# Project Plan: Tiered Network Threat Detector

A multi-stage network intrusion detection and triage pipeline for local execution. The system pairs deterministic packet inspection and calibrated gradient-boosted flow classification with a fine-tuned local LLM (`Inkling-2-Mini`) for asynchronous incident triage and MITRE ATT&CK attribution.

## 1. System Architecture

Detection is split across three tiers by latency budget so LLM inference never blocks inline packet processing:

```text
+----------------------- Local Host -----------------------+
|                                                          |
|  Network Sensor (Linux Host or Colima/Lima VM)           |
|  +----------------------------------------------------+  |
|  |  Docker Lab  -->  Virtual Bridge (veth)            |  |
|  |                     |                              |  |
|  |  Tier 0: Suricata + ET Open Rules (per-packet, us) |  |
|  |                     | pass                         |  |
|  |  Tier 1: Zeek -> LightGBM (per-flow window, ms)    |  |
|  |                     | escalate 5-15%               |  |
|  +---------------------+------------------------------+  |
|                        | JSONL over local Unix socket    |
|                        v                                 |
|  Tier 2: Inkling-2-Mini LoRA (per-window, seconds)       |
|          Async triage, MITRE mapping & evidence JSON     |
|                        |                                 |
|                        v                                 |
|          SQLite -> FastAPI -> Streamlit Dashboard        |
+----------------------------------------------------------+

Offline Training Pipeline:
Local Host -> Tinker (SFT / GRPO) -> Export LoRA Adapter
  -> Merge & Quantize (GGUF) -> Local llama.cpp Server
```

## 2. Detection Tiers

* **Tier 0 (Suricata):** ET Open rules and custom indicator lists running inline at per-packet latency.
* **Tier 1 (LightGBM):** 19 Zeek window features wrapped with a prefit isotonic calibrator (`model/stage1/calibrated.py`), paired with a threshold gate (`tau_low`) and heuristic overrides (DNS entropy, periodic beaconing). Clears confident-benign windows and escalates the remainder (5-15% of traffic) to Tier 2. Calibration and threshold selection run on disjoint splits.
* **Tier 2 (Inkling-2-Mini LoRA):** Outputs structured JSON (`verdict`, `severity`, `attack_tier`, `mitre_technique`, `evidence_flows`, `reasoning`) on escalated windows. Attacker-controlled strings are replaced with structural descriptors before prompt assembly to mitigate prompt injection.

## 3. Model Training and Offline Transfer

SFT and optional GRPO run on Tinker (`thinkingmachines/Inkling-2-Mini:peft:65536:free`, LoRA rank 32). Exported adapters are merged, quantized to GGUF, and loaded into a local `llama.cpp` server for offline inference. Remote checkpoints are deleted after export.

* **SFT Targets:** `verdict`, `severity`, `mitre_technique`, and `evidence_flows` come from ground-truth labels; `reasoning` is templated from window features. Training windows are filtered through the saved Tier-1 model and gate (`model/stage1/escalate.py`) so the fine-tuning distribution matches escalated traffic.
* **GRPO Reward:** Parse failures receive the heaviest penalty; `verdict` scores `+1` / `-1` with an additional `-1` penalty for false positives; `evidence_flows` is scored by F1 against labeled malicious flows; `mitre_technique` adds `+0.5` when correct (not applied to `BENIGN`). Samples `G >= 8` rollouts per window, drops zero-variance groups, and applies a KL penalty.

## 4. Execution Phases

1. **P1 Platform and Data:** Isolated Docker lab, Zeek capture, label join, and sanitization into `data/windows.jsonl`.
2. **P2 Tier 1:** LightGBM training, isotonic calibration, and escalation gate validation on the held-out variant.
3. **P3 Tier 0:** Suricata with ET Open rules; `tcpreplay` throughput and per-packet latency benchmarks.
4. **P4 Tier 2:** Few-shot baseline, SFT, and GRPO alignment on the escalated slice.
5. **P5 Integration:** Sensor pipeline, isolated detection network, and local GGUF model serving.
6. **P6 Dashboard and Replay:** SQLite persistence, FastAPI backend, and Streamlit inspection UI.
7. **P7 Evaluation:** Tier ablations, evasion testing, leakage audit, and performance benchmarks.

## 5. Evaluation Suite

* **Model and Tier Ablations (Held-Out Test Set):** Tier 1 alone vs. Tier 1 + second LightGBM on escalated windows vs. few-shot base LLM vs. SFT LLM vs. SFT + GRPO.
* **Evasion Variants (Frozen Models):** 50% timing jitter, packet padding, 10x decoy flows, User-Agent rotation with DNS splitting, and low-and-slow exfiltration.
* **Prompt-Injection Verification:** Payloads embedded in SNI, DNS queries, and User-Agent headers to confirm raw attacker strings never reach the LLM.
* **Leakage Audit:** Held-out implant variant, cross-source transfer, and feature-perturbation tests (TTL and packet sizes) to verify behavioral generalization.

## 6. Reproducibility

* Fixed random seeds across dataset splits, LightGBM training, and rollout sampling.
* Base-model revision, dependencies, and Zeek version recorded in each experiment report (`reports/<run_id>/{config,metrics}.json`).
* Unit tests covering window serialization, sanitization, labeling, and GRPO verifiers.

## 7. Safety and Data Handling

* The lab Docker network runs with `internal: true` and no outbound internet routing.
* Simulated implants target hardcoded lab hosts only and are not packaged as standalone tools.
* External malware traffic archives are processed strictly as static PCAPs; binaries are never executed.
* Forensics lookup maps containing raw IPs from public datasets remain in gitignored `data/`.
* Derived datasets from CIC-IDS2017 and CTU-13 are excluded from version control; upstream datasets are credited.

## 8. Limitations

* Synthetic lab captures cover a single scripted implant family; broader threat diversity relies on external benchmarks.
* Fixed 60 s aggregation windows miss multi-day low-and-slow campaigns across window boundaries.
* Encrypted Client Hello (ECH) obscures SNI-derived features.
* SFT `reasoning` text is generated from feature templates rather than human analyst writeups.
* Throughput and isolation benchmarks run on virtual interfaces (`veth` / `tcpreplay`) rather than physical NIC line rates or hardware air-gaps.
