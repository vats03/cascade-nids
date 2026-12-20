# Results

All metrics are from logged runs on held-out splits.

## Tier 1 (LightGBM)

### Synthetic Lab Data (Single-Class Hosts)

- **Dataset:** 6 lab runs (`run_01`..`run_06`), 47 sanitized 60 s windows, one scripted implant vs. one benign generator on identical Docker images.
- **Split:** by run (`train=run_01..03`, `calib=run_04`, `thresh=run_05`, `test=run_06`).
- **Pipeline:** PCAP -> Zeek -> per-host 60 s windows -> runlog label join -> 19 features -> LightGBM -> isotonic calibration -> 3-way gate.

| Metric | run_06 (held out) |
| --- | --- |
| PR-AUC | 1.00 |
| Recall @ 1% FPR | 1.00 |
| Gate miss rate | 0.00 |
| Escalation rate | 14.3% (1/7) |

### Synthetic Lab Data (Mixed Windows, Evasion, Periodic Benign)

- **Dataset:** 6 runs, 101 windows, 4 hosts: bursty benign (`workstation`), periodic benign (`poller`), malicious (`implant`), and compromised host (mixed benign traffic + low-rate C2). Evasion modes varied per run (`none`, `jitter`, `decoy`, `slow`).

| Metric | run_06 (held out, slow evasion) |
| --- | --- |
| PR-AUC | 1.00 |
| Recall @ 1% FPR | 1.00 |
| Gate miss rate | 0.00 |
| Escalation rate | 0.0% |

Top features: `byte_ratio` and `unique_dst_ips`. Every malicious window contacts a second destination (C2 port 8443), separating the synthetic classes cleanly. The periodic `poller` stays benign because it contacts a single host.

### CIC-IDS2017

- **Dataset:** CIC-IDS2017 (all 5 days via Hugging Face mirror), Zeek -> 60 s per-host windows -> 19 features. Labels joined by unordered 5-tuple from CICFlowMeter CSVs. 26,685 windows, 891 malicious (3.3%).
- **Splits (`model/stage1/train.py --split`):**
  - `stratified`: in-distribution random window split (all attack types across train and test).
  - `run`: cross-day split (`train=Fri+Mon`, `calib=Thu`, `thresh=Tue`, `test=Wed`).

| Metric | In-distribution (stratified) | Cross-day (run) |
| --- | --- | --- |
| PR-AUC | 0.65 | 0.10 |
| Recall @ 1% FPR | 0.28 | 0.00 |
| Gate miss rate | 2.2% | 11.1% |
| Benign cleared by Stage 1 | 68% | 62% |
| Escalated to Stage 2 | 34% | 38% |

---

## Tier 2 (Inkling-2-Mini LoRA)

### CIC-IDS2017 Held-Out Day (Wednesday)

- **Model:** Inkling-2-Mini, LoRA rank 32, batch size 16, lr 1e-4, temperature 0.0 at inference.
- **Train:** 2,500 balanced escalated windows from Fri/Mon/Thu/Tue.
- **Eval:** 100 balanced held-out Wednesday windows (72 malicious / 28 benign).

| Metric | Base (zero-shot) | Base (4-shot) | SFT (e2) | SFT (e3) |
| --- | --- | --- | --- | --- |
| JSON validity | 0.00 | 0.19 | 1.00 | 1.00 |
| Verdict F1 | 0.00 | 0.10 | 0.99 | 0.986 |
| Verdict precision / recall | - / 0.00 | 0.40 / 0.06 | 0.99 / 0.99 | 0.986 / 0.986 |
| Evidence F1 | - | 0.67* | 0.94 | 0.888 |
| MITRE accuracy | - | 0.25* | 0.10 | 0.127 |
| Hallucination rate | - | 0.00 | 0.00 | 0.00 |

*\*4-shot MITRE accuracy is 1 of 4 valid malicious predictions (19% valid JSON overall).*

### MITRE Seen vs. Unseen Breakdown (`model/stage2/mitre_breakdown.py`)

Evaluated on `SFT (e3)` predictions over the 72 malicious Wednesday windows (`T1498` appears as Friday DDoS in training; `T1499` does not appear in Fri/Mon/Thu/Tue training):

| Gold technique | In training | MITRE accuracy | Verdict recall | n |
| --- | --- | --- | --- | --- |
| T1498 (DoS Hulk) | Yes | 1.000 | 1.000 | 9 |
| T1499 (slowloris) | No | 0.000 | 0.984 | 63 |

Detection generalizes to the unseen attack (`0.984` recall), while MITRE attribution requires the technique to be present in training data.

### GRPO / RLVR Comparison

**Saturated baseline (`SFT-e3` init):** 30 iterations x 8 windows/iter x G=8 rollouts, lr 2e-5, temperature 0.7, deterministic reward (`model/stage2/verifiers.py`), `importance_sampling` loss. 17/30 iterations produced non-zero gradients (13/30 had uniform group rewards).

| Metric | SFT-e3 | GRPO | Delta |
| --- | --- | --- | --- |
| JSON validity | 1.00 | 1.00 | 0 |
| Verdict F1 | 0.986 | 0.979 | -0.007 |
| Verdict precision / recall | 0.986 / 0.986 | 0.986 / 0.972 | 0 / -0.014 |
| Evidence F1 | 0.888 | 0.901 | +0.013 |
| MITRE accuracy | 0.127 | 0.114 | -0.013 |
| Hallucination rate | 0.00 | 0.00 | 0 |
| Confusion (tp/fp/fn/tn) | 71 / 1 / 1 / 27 | 70 / 1 / 2 / 27 | +1 FN |

**Undertrained baseline (1 epoch, 400 examples):** Same GRPO setup; 40/40 iterations produced non-zero gradients.

| Metric | Weak SFT | GRPO on weak |
| --- | --- | --- |
| Verdict F1 | 0.879 | 0.904 |
| Verdict precision | 0.899 | 0.968 |
| Verdict recall | 0.861 | 0.847 |
| Evidence F1 | 0.771 | 0.869 |
| False positives | 7 | 2 |
| JSON validity | 0.99 | 1.00 |

---

## Cross-Dataset Evaluation (UNSW-NB15)

`UNSW-NB15_1.csv` (700k flows) loaded via `pipeline/unsw.py`, windowed per host (`149.171.126.0/24`), and labeled via `pipeline/unsw_taxonomy.py`. Held-out evaluation set: 135 balanced windows (excluded from combined training by prompt text).

- **CIC+UNSW (v1, `model/stage2/build_combined_sft.py`):** 400+400 CIC and 400+400 UNSW examples, 1 epoch.
- **CIC+UNSW (class-balanced, `model/stage2/build_balanced_combined.py`):** equal cap per MITRE technique across both datasets, 1 epoch. Recommended Stage-2 checkpoint.

### Held-Out UNSW-NB15 (135 windows)

| Metric | CIC-only SFT-e3 | CIC+UNSW (v1) | CIC+UNSW (class-balanced) |
| --- | --- | --- | --- |
| JSON validity | 1.00 | 1.00 | 1.00 |
| MITRE accuracy | 0.21 | 0.41 | 0.50 |
| Evidence F1 | 0.774 | 0.923 | 0.920 |
| Verdict precision | 0.808 | 0.989 | 1.000 |
| Verdict recall | 0.955 | 0.855 | - |
| Benign tn / fp | 0 / 25 | 24 / 1 | - |

### Held-Out CIC-IDS2017 Wednesday (100 windows)

| Metric | CIC-only SFT-e3 | CIC+UNSW (v1) | CIC+UNSW (class-balanced) |
| --- | --- | --- | --- |
| MITRE accuracy (overall) | 0.127 | ~0.74 | 0.84 |
| T1499 slowloris accuracy | 0.000 | 0.794 | 0.89 |
| T1498 DoS Hulk accuracy | 1.000 | 0.333 | 0.00* |
| Evidence F1 | 0.888 | 0.973 | 0.96 |
| Verdict F1 | 0.986 | 0.965 | 0.91 |
| Hallucination rate | 0.00 | - | 0.00 |

*\*UNSW-NB15 maps all DoS flows to `T1499`; CIC's 9 volumetric-DoS (`T1498`) windows are attributed as `T1499`.*

**Notes and data constraints:**
- Training an unbalanced 2-epoch CIC+UNSW run collapsed predictions to UNSW's majority class (`T1190`, ~65% of UNSW malicious windows); per-technique capping resolved this.
- UNSW's three techniques not in CIC-IDS2017 (`T1133`, `T1203`, `T1210`) appear in only 3, 6, and 1 windows respectively in `UNSW-NB15_1` after 60 s windowing.
- UNSW-NB15 lacks DNS query and TLS SNI fields and uses different connection-state codes than Zeek, leaving those features zeroed or misaligned.

---

## Tier 0 (Suricata)

`pipeline/suricata_runner.py` runs Suricata 8 with the ET Open ruleset offline on a PCAP, parses `eve.json`, drops `SURICATA ...` and `Generic Protocol Command Decode` noise, extracts MITRE technique IDs from rule metadata, and joins alerts onto 60 s per-host windows by `(host, start_ts)`.

On synthetic lab PCAPs, Suricata emits only invalid-checksum decoder events (1,830 TCPv4 / 54 UDPv4) and 0 ET threat alerts (`alerts: 0` after filtering).

On the **CIC-IDS2017 attack-day PCAPs** (real attack traffic), the same ET Open ruleset fires genuine commodity signatures:

| Day (attack type) | ET Open alerts | Alert windows | Suricata MITRE tags |
| --- | --- | --- | --- |
| Tuesday (brute force) | 1,523 | 264 | T1102, T1205, T1567, T1614 |
| Wednesday (DoS) | 1,450 | 262 | T1102, T1614 |
| Thursday (web attacks / infiltration) | 25,551 | 331 | T1102, T1566, T1567, T1614 |
| Friday (port scan / DDoS / botnet) | 1,538 | 234 | T1102, T1614 |

Day-wide over the monitored `192.168.10.0/24` hosts (ET Open via `suricata-update`, `pipeline/suricata_runner`). Folded onto the 110 escalated demo windows (`demo/fold_suricata.py`), 3 overlap an ET-alert 60 s window: an `ET SCAN` MSSQL-port hit on a malicious Friday window (Tier-0 corroborating the cascade), plus `ET DNS .cc TLD` and `ET INFO OpenSSL Demo CA` on benign windows. The small overlap is expected — the demo windows are mostly LLM-escalated C2 / slow-DoS sessions that commodity ET signatures do not flag, so Tier-0 (known-threat signatures) and Tier-2 (behavioral LLM triage) are complementary rather than redundant.

---

## End-to-End Cascade

`model/cascade.py` chains PCAP -> Zeek -> 60 s windows -> Tier 0 (optional) -> Tier 1 gate -> Tier 2 LLM (`model/stage2/infer.py`).

- On CIC-IDS2017 Wednesday, Stage 1 clears 69% of windows as benign and escalates 31%.
- In a 40-window run using the class-balanced Stage-2 checkpoint, 24 windows cleared at the gate and 16 escalated; the LLM flagged 3 malicious windows (`T1071.001`, `T1595`, `T1499`), including 2 low-probability windows (`p=0.02`, `0.006`) escalated by heuristic overrides (`high_dns_entropy`, `periodic_beacon`).
- Offline mode (`--no-stage2`) runs Tiers 0-1 without Tinker; `--windows` skips Zeek.

---

## Latency (`scripts/benchmark_latency.py`)

Measured wall-clock on a 10-core M-series Mac:

| Tier | Latency | Notes |
| --- | --- | --- |
| Tier 1 (LightGBM gate) | ~6.7 us/window amortized (150k/s batch); ~0.6 ms single-call | single-call includes Python/pandas overhead |
| Tier 0 (Suricata) | ~4-5 s fixed startup | rule-load dominated on small PCAPs |
| Tier 2 (LLM) | ~4.3 s/window | hosted Tinker round-trip + rate limiting |

With 69% of windows cleared at Tier 1, mean per-window cascade latency drops from 4.29 s (LLM on all windows) to ~1.33 s (~3.2x).

---

## Evasion and Leakage Audit (`scripts/evasion_audit.py`)

Feature perturbations applied to 891 held-out malicious CIC-IDS2017 windows scored by the Stage-1 gate:

| Tactic | Escalation recall |
| --- | --- |
| baseline | 0.987 |
| jitter | 0.987 |
| packet padding | 0.987 |
| DNS splitting / entropy-normalize | 0.988 |
| decoy flows | 0.967 |
| low-and-slow | 0.948 |

Zeroing individual features (`iat_cv`, `dns_max_entropy`, `orig_bytes_sum`, `resp_bytes_sum`, `flow_count`, `failed_conn_ratio`, `duration_max`) keeps escalation recall in 0.945-1.00 (`duration_max`: 0.945; `iat_cv`: 1.00 via periodic-beacon heuristic). Perturbations operate on derived window features and measure Stage-1 escalation recall only.

---

## Stage-2 Ablation: LightGBM vs. LLM (`scripts/ablation_llm_vs_tree.py`)

Evaluated on the same 100 held-out Wednesday windows using the 19 Stage-1 features (verdict head + MITRE multiclass head):

| Stage-2 model | Verdict F1 | MITRE accuracy | Evidence F1 |
| --- | --- | --- | --- |
| LightGBM, CIC-only | 0.22 | 0.04 | n/a |
| LightGBM, balanced CIC+UNSW | 0.36 | 0.14 | n/a |
| LLM, CIC-only (SFT-e3) | 0.99 | 0.13 | 0.89 |
| LLM, balanced CIC+UNSW | 0.91 | 0.84 | 0.96 |

LightGBM achieves 1.00 precision but 0.12-0.22 recall on Wednesday slow-DoS windows and cannot localize evidence flows.

---

## Prompt-Injection Defense

- **Structural (`tests/test_prompt_injection.py`):** Four payloads embedded in TLS SNI and DNS query names (imperative override, dotted variant, hyphenated long label, JSON/markup break-out) pass through `pipeline/serialize.py` and `WindowTokenizer`. Every payload reduces to `DOMAIN_k(labels=...,len=...,ent=...,tld=other)` with zero leaked words. Unit test suite: 54 tests collected.
- **Behavioral (`scripts/check_injection_behavior.py`):** Appending raw injection imperatives directly to serialized prompts (bypassing the sanitizer) can flip verdicts to `BENIGN` or cause JSON parse failures.
