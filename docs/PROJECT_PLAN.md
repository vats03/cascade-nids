# Architecture and Design: Tiered Network Threat Detector

A multi-stage network intrusion detection and triage pipeline operating on flow headers and metadata only (no packet payload). The system pairs offline signature inspection and calibrated gradient-boosted flow classification with a fine-tuned LLM (`Inkling-2-Mini`) for incident triage, flow localization, and MITRE ATT&CK attribution.

## 1. System Architecture

Detection is split across three tiers by latency budget so LLM inference runs only on escalated windows:

```text
PCAP -> Zeek (flow headers/metadata) -> 60 s per-host windows -> sanitize
                                                        |
   Tier 0: Suricata + ET Open (offline) --------------->| (optional signature + MITRE enrichment)
                                                        v
                                    Tier 1: LightGBM (calibrated) + gate
                            cleared BENIGN <-- p < tau_low and no heuristic
                                    escalate --> p >= tau_low or heuristic fires
                                                        v
                                    Tier 2: Inkling-2-Mini LoRA (hosted Tinker sampler)
                                    JSON: verdict, severity, MITRE technique, evidence flows
                                                        v
                     demo/build_demo_data.py -> demo/data.json -> static + Streamlit UI
```

`model/cascade.py` runs the chain end to end; `model/stage2/infer.py` handles Tier-2 inference.

## 2. Detection Tiers

* **Tier 0 (Suricata):** Runs Suricata with ET Open rules offline on PCAPs (`pipeline/suricata_runner.py`), parses `eve.json`, filters `SURICATA ...` and `Generic Protocol Command Decode` events, extracts MITRE technique IDs from rule metadata, and joins alerts onto 60 s per-host windows by `(host, start_ts)`.
* **Tier 1 (LightGBM):** 19 Zeek window features (`pipeline/features.py`) wrapped with a prefit isotonic calibrator (`model/stage1/calibrated.py`), paired with a threshold gate (`tau_low`, set on the threshold split from `benign_clear_fraction`) and heuristic overrides (`dns_max_entropy > 3.8`, or `iat_cv < 0.2` with `flow_count >= 4`). Clears confident-benign windows and escalates the remainder (31-38% on CIC-IDS2017) to Tier 2. Training, calibration, threshold selection, and testing run on disjoint splits.
* **Tier 2 (Inkling-2-Mini LoRA):** Outputs Pydantic-validated JSON (`verdict`, `severity`, `attack_tier`, `mitre_technique`, `evidence_flows`, `reasoning`) via `model/stage2/schema.py` on escalated windows. Raw IPs become positional tokens (`INTERNAL_HOST_k`, `EXTERNAL_IP_k`), and attacker-controlled SNI and DNS query names become structural descriptors (`DOMAIN_k(labels=...,len=...,ent=...,tld=...)`) before prompt assembly to block prompt injection.

## 3. Model Training

SFT and GRPO run on Tinker (`thinkingmachines/Inkling-2-Mini:peft:65536:free`, LoRA rank 32). Inference queries Tinker's hosted sampler using the checkpoint manifest (`sft_done.json` or `grpo_done.json`).

* **SFT Targets:** `verdict`, `severity`, `attack_tier`, `mitre_technique`, and `evidence_flows` come from ground-truth labels; `reasoning` is templated from window features (`model/stage2/build_sft_data.py`). Training windows are filtered through a saved Tier-1 model and gate (`model/stage1/escalate.py`) so training matches the escalated distribution.
* **Class Balancing:** `model/stage2/build_balanced_combined.py` caps malicious examples per MITRE technique across CIC-IDS2017 and UNSW-NB15 (excluding held-out UNSW eval prompts) to prevent majority-class collapse.
* **GRPO Reward (`model/stage2/verifiers.py`):** Parse failure scores `-3.0`; `verdict` scores `+1.0` / `-1.0` with an additional `-1.0` penalty for false positives; citing flow indices outside `1..n_flows` adds `-1.5`; for `MALICIOUS` gold windows, adds `+0.5 * evidence_f1` and `+0.5` for exact `mitre_technique` match. `model/stage2/train_grpo.py` samples `G = 8` rollouts per window, drops constant-reward groups, and updates with `importance_sampling` loss.

## 4. Evaluation Suite

* **Model and Tier Ablations (`scripts/ablation_llm_vs_tree.py`, `model/stage2/evaluate_live.py`):** Tier 1 alone vs. second LightGBM on escalated windows vs. zero-shot/4-shot base LLM vs. SFT LLM vs. SFT + GRPO.
* **Evasion and Leakage Audit (`scripts/evasion_audit.py`):** Perturbs derived Stage-1 features (jitter, packet padding, decoy flows, DNS splitting, low-and-slow) and zeros individual features on 891 malicious windows to measure gate escalation recall.
* **Prompt-Injection Verification:**
  * Structural (`tests/test_prompt_injection.py`): Verifies SNI and DNS payloads never leak into serialized window prompts.
  * Behavioral (`scripts/check_injection_behavior.py`): Appends raw override strings directly to serialized prompts to test sanitizer-bypass behavior.
* **Latency Benchmark (`scripts/benchmark_latency.py`):** Measures per-window wall-clock latency across Tier 0, Tier 1, and Tier 2.

## 5. Dashboard and Replay

The interactive demo lives in `demo/`: `demo/build_demo_data.py` converts the recorded cascade decisions (`demo/demo_events.json`) into `demo/data.json`, which a dependency-free single-page app (`demo/index.html`, `demo/app.js`, `demo/style.css`) renders as a Detection Explorer plus a Results & Evaluations tab (KPIs, MITRE counts, cascade routing split, and the logged eval tables). `demo/streamlit_app.py` wraps the same app for Streamlit Community Cloud.

## 6. Reproducibility

* Fixed random seeds (`configs/default.json` and CLI defaults) across splits, LightGBM training, dataset sampling, and GRPO batches.
* Evaluation scripts write JSON reports under `reports/` (`stage1_metrics.json`, `stage2_eval.json`, `ablation_llm_vs_tree.json`, `evasion_audit.json`, `latency.json`).
* Unit tests (`tests/`, 54 tests) cover windowing, sanitization, labeling, taxonomy mapping, balanced dataset construction, prompt injection, cascade routing, dashboard event mapping, and GRPO verifiers.

## 7. Safety and Data Handling

* The lab Docker network (`lab/docker-compose.yml`) runs with `internal: true` and no outbound routing.
* Simulated implants target hardcoded lab hosts only and are not packaged as standalone tools.
* External traffic captures are processed strictly as static PCAPs or CSVs; binaries are never executed.
* Forensics lookup maps (`data/forensics/<window_id>.json`) written by `pipeline/build_windows.py` remain in gitignored `data/`.
* Derived datasets from CIC-IDS2017 and UNSW-NB15 are excluded from version control; upstream datasets are credited.

## 8. Limitations

* Synthetic lab captures cover a single scripted implant family; broader attack diversity relies on CIC-IDS2017 and UNSW-NB15.
* Fixed 60 s tumbling windows miss multi-day low-and-slow campaigns across window boundaries.
* UNSW-NB15 lacks DNS and TLS-SNI fields, uses non-Zeek connection states, and merges DoS into a single `DoS` label (`T1499`) rather than separating volumetric (`T1498`) and slow (`T1499`) DoS.
* Encrypted Client Hello (ECH) obscures SNI-derived features.
* SFT `reasoning` text is generated from feature templates rather than human analyst writeups.
* Hosted LLM inference latency is seconds per window (~4.3 s).
