# Project Plan: Tiered Network Threat Detector

A multi-stage network intrusion detection and triage pipeline designed for local execution on macOS. The system pairs deterministic packet inspection and calibrated gradient-boosted flow classification with a fine-tuned local LLM (`Inkling-2-Mini`) for asynchronous incident triage and MITRE ATT&CK attribution.

## 1. System Architecture

Detection is split across three tiers by latency budget so that heavy model inference never blocks inline packet forwarding:

```text
+----------------------- macOS Host -----------------------+
|                                                          |
|  Linux VM (Colima / Lima) — Network Sensor               |
|  +----------------------------------------------------+  |
|  |  Docker Lab  -->  Virtual Bridge (veth)            |  |
|  |                     |                              |  |
|  |  Tier 0: Suricata + ET Open Rules (per-packet, µs) |  |
|  |                     | pass                         |  |
|  |  Tier 1: Zeek -> LightGBM (per-flow window, ms)    |  |
|  |                     | escalate 5–15%               |  |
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
Mac Host -> Tinker (SFT / GRPO) -> Export LoRA Adapter -> Merge & Quantize (GGUF) -> Local llama.cpp Server
```
## 2. Detection Tiers

* **Tier 0 (Suricata):** ET Open rules and known-bad indicators running inline at per-packet latency.
* **Tier 1 (LightGBM):** 19 Zeek window features, isotonic-calibrated with `FrozenEstimator`, using a 3-way gate (`tau_low`, `tau_high`) plus heuristic overrides (DNS entropy, beacon regularity, protocol pivot). Routes 5–15% of traffic to Tier 2. Calibration and threshold selection use separate splits.
* **Tier 2 (Inkling-2-Mini LoRA):** Outputs structured JSON (`verdict`, `severity`, `attack_tier`, `mitre_technique`, `evidence_flows`, `reasoning`) on escalated windows. Attacker-controlled strings are replaced with structural descriptors before prompt assembly to block prompt injection.

## 3. Model Training and Offline Transfer

SFT, followed by optional GRPO, runs on Tinker (`thinkingmachines/Inkling-2-Mini:peft:65536:free`, LoRA rank 32). The exported adapter is merged, quantized to GGUF, and loaded into the local Tier 2 `llama.cpp` server so inference never leaves the Mac. Remote checkpoints are deleted after export.

* **SFT Targets:** `verdict`, `severity`, `mitre_technique`, and `evidence_flows` come from ground-truth labels; `reasoning` is templated from window features. Training windows are scored with out-of-fold Stage-1 predictions so the escalated training distribution matches production traffic.
* **GRPO Reward:** Parse failures receive the heaviest penalty; `verdict` scores `+1` / `-1`; false positives take an extra `-1` penalty (milder than `-2` to preserve recall); `evidence_flows` are scored by F1 against labeled malicious flows; `mitre_technique` adds `+0.5` when correct (not applied to `BENIGN`). Uses `G >= 8`, drops zero-variance groups, and retains a KL penalty term.

## 4. Execution Phases

1. **P1 Platform + Data:** Colima/Lima VM, same-stack lab, Zeek capture, label join, and sanitization into `data/windows.jsonl`.
2. **P2 Tier 1:** LightGBM training, calibration, and 3-way gate validation on the held-out variant.
3. **P3 Tier 0:** Suricata with ET Open rules; `tcpreplay` line-rate and per-packet latency benchmarks.
4. **P4 Tier 2:** Few-shot baseline, SFT, and optional GRPO (must outperform a second tree on the escalated slice).
5. **P5 Integration:** VM sensor pipeline, isolated detection network, and offline model loading.
6. **P6 Dashboard + Replay:** SQLite persistence, FastAPI backend, and Streamlit inspection UI.
7. **P7 Evaluation:** Ablations, evasion suite, leakage audit, and performance benchmarks.

## 5. Evaluation Suite (P7)

* **Model & Tier Ablations (Held-Out Test Set):** Tier 1 alone vs. Tier 1 + second LightGBM on escalated windows vs. few-shot base LLM vs. SFT LLM vs. SFT + GRPO.
* **Evasion Variants (Frozen Models):** 50% timing jitter, packet padding, 10x decoy flows, User-Agent rotation with DNS splitting, and low-and-slow exfiltration.
* **Prompt-Injection Verification:** Payloads embedded in SNI, DNS queries, and User-Agent headers to confirm the LLM never receives raw attacker strings.
* **Leakage Audit:** Held-out implant variant, cross-source transfer, and feature corruption tests (TTL and packet sizes) to verify behavioral generalization. All reported metrics come directly from logged runs.

## 6. Reproducibility

Seeds for splits, LightGBM, sampling. Pinned base-model revision, deps, Zeek version in
each report. Every experiment writes `reports/<run_id>/{config,metrics}.json`. Unit
tests for serializer, sanitizer, labeller, verifiers.

## 7. Safety

Lab network `internal: true`. Implant is scripted, lab-only, hardcoded lab targets, not
released as a standalone tool. MTA archives (if used) parsed as PCAP only; executables
never run. Forensics maps (real IPs from public data) stay in gitignored `data/`.
CIC-IDS2017 and CTU-13 credited; derived data not republished.

## 8. Limitations (for the README)

Mostly synthetic traffic from one implant family. 60 s windows miss slow multi-day
campaigns. Encrypted Client Hello would hide SNI features. SFT reasoning text is
templated. Line-rate and air-gap are virtual, measured and labeled as such.
