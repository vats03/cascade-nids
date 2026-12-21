# Results

All metrics are from logged runs. Tier 1 = Stage 1 (the LightGBM gate); Tier 2 = Stage 2 (the LLM). The split used is named per section.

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
| Benign cleared by Stage 1 (% of benign windows) | 68% | 62% |
| Escalated to Stage 2 (% of all windows) | 34% | 38% |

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

*The base-model JSON validity (0.00 / 0.19) is partly an evaluation-setup artifact: `model/stage2/evaluate_live.py` rendered base prompts at `--effort 0.9` with `--max-tokens 300`, so a reasoning base model can exhaust its token budget before emitting JSON, and `verifiers.parse` required strict JSON. The default is now `--max-tokens 700` and the parser tolerates code-fenced JSON, so the base figure is a lower bound rather than the model's ceiling. Fine-tuning still provides the decisive lift (JSON validity to 1.00, Verdict F1 to 0.99).*

### MITRE Seen vs. Unseen Breakdown (`model/stage2/mitre_breakdown.py`)

Evaluated on `SFT (e3)` predictions over the 72 malicious Wednesday windows (`T1498` appears as Friday DDoS in training; `T1499` does not appear in Fri/Mon/Thu/Tue training):

| Gold technique | In training | MITRE accuracy | Verdict recall | n |
| --- | --- | --- | --- | --- |
| T1498 (DoS Hulk) | Yes | 1.000 | 1.000 | 9 |
| T1499 (slowloris) | No | 0.000 | 0.984 | 63 |

Detection generalizes to the unseen attack (`0.984` recall), while MITRE attribution requires the technique to be present in training data.

**End-to-end MITRE accuracy.** The MITRE accuracy reported elsewhere is *detected-only* (`model/stage2/metrics.py`, `mitre_accuracy`): "given a correct MALICIOUS verdict, is the technique right?" The *end-to-end* figure (`mitre_accuracy_overall`) instead counts every malicious window that carries a technique, so a missed detection is a miss and Generic / unlabeled windows are excluded:

| Checkpoint | Verdict recall | MITRE (detected) | MITRE (end-to-end) |
| --- | --- | --- | --- |
| CIC Wed, SFT-e3 | 0.986 | 0.127 | 0.125 |
| CIC Wed, CIC+UNSW balanced | 0.931 | 0.836 | 0.778 |
| UNSW, SFT-e3 (CIC-only) | 0.955 | 0.210 | 0.047 |
| UNSW, CIC+UNSW balanced | 0.764 | 0.500 | 0.494 |

On CIC Wednesday the gap is small (high recall, no unlabeled windows). On UNSW the detected figure flatters CIC-only SFT-e3 (0.210 vs 0.047 end-to-end): most of its "hits" are correctly calling UNSW Generic windows `null`, not real attribution. Combined CIC+UNSW training is what lifts genuine UNSW attribution (0.047 to 0.494 end-to-end).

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
| Verdict recall | 0.955 | 0.855 | 0.764 |
| Benign tn / fp | 0 / 25 | 24 / 1 | 25 / 0 |

### Held-Out CIC-IDS2017 Wednesday (100 windows)

| Metric | CIC-only SFT-e3 | CIC+UNSW (v1) | CIC+UNSW (class-balanced) |
| --- | --- | --- | --- |
| MITRE accuracy (overall) | 0.127 | ~0.74 | 0.84 |
| T1499 slowloris accuracy | 0.000 | 0.794 | 0.89 |
| T1498 DoS Hulk accuracy | 1.000 | 0.333 | 0.00* |
| Evidence F1 | 0.888 | 0.973 | 0.96 |
| Verdict F1 | 0.986 | 0.965 | 0.91 |
| Hallucination rate | 0.00 | 0.00 | 0.00 |

*\*UNSW-NB15 maps all DoS flows to `T1499`; CIC's 9 volumetric-DoS (`T1498`) windows are attributed as `T1499`.*

**Notes and data constraints:**
- The class-balanced checkpoint trades recall for precision on held-out UNSW: verdict precision rises to 1.000 (0 false positives on the 25 benign windows) while verdict recall falls to 0.764 (26 of 110 malicious windows missed).
- Training an unbalanced 2-epoch CIC+UNSW run collapsed predictions to UNSW's majority class (`T1190`, ~65% of UNSW malicious windows); per-technique capping resolved this.
- UNSW's three techniques not in CIC-IDS2017 (`T1133`, `T1203`, `T1210`) appear in only 3, 6, and 1 windows respectively in `UNSW-NB15_1` after 60 s windowing.
- UNSW-NB15 lacks DNS query and TLS SNI fields and uses different connection-state codes than Zeek, leaving those features zeroed or misaligned.

---

## Tier 0 (Suricata)

`pipeline/suricata_runner.py` runs Suricata 8 with the ET Open ruleset offline on a PCAP, parses `eve.json`, drops `SURICATA ...` and `Generic Protocol Command Decode` noise, extracts MITRE technique IDs from rule metadata, and joins alerts onto 60 s per-host windows by `(host, start_ts)`.

On synthetic lab PCAPs, Suricata emits only invalid-checksum decoder events (1,830 TCPv4 / 54 UDPv4) and 0 ET threat alerts (`alerts: 0` after filtering).

On the **CIC-IDS2017 day PCAPs**, the same ET Open ruleset fires commodity signatures (Monday is the all-benign baseline day):

| Day (attack type) | ET Open alerts | Alert windows | Suricata MITRE tags |
| --- | --- | --- | --- |
| Monday (all benign, baseline) | 8,279 | 538 | T1205, T1567, T1614 |
| Tuesday (brute force) | 1,523 | 264 | T1102, T1205, T1567, T1614 |
| Wednesday (DoS) | 1,450 | 262 | T1102, T1614 |
| Thursday (web attacks / infiltration) | 25,551 | 331 | T1102, T1566, T1567, T1614 |
| Friday (port scan / DDoS / botnet) | 1,538 | 234 | T1102, T1614 |

Day-wide over the monitored `192.168.10.0/24` hosts (ET Open via `suricata-update`, `pipeline/suricata_runner`). Monday carries no attacks yet produces 8,279 alerts across 538 windows, dominated by informational/policy signatures (`ET JA3 Possible Adware` x6,092, TLS handshake failures, STUN, DNS TLD queries): ET Open commodity rules are noisy on ordinary benign traffic. Folded onto the 110 demo windows (`demo/fold_suricata.py`), 4 coincide with an ET-alert 60 s window: one `ET SCAN` MSSQL-port hit on a malicious Friday window, and three informational hits on benign windows (`ET DNS .cc TLD`, `ET INFO OpenSSL Demo CA`, `ET INFO .biz TLD`). The ET Open MITRE tags above (`T1102`, `T1205`, `T1566`, `T1567`, `T1614`) describe the signature categories, not the CIC ground-truth attack classes (brute force `T1110`, DoS `T1498`/`T1499`, port scan `T1595`); Tier-0 adds an independent known-signature view alongside the behavioral LLM tier. A demo window with no alert is left empty.

---

## End-to-End Cascade

`model/cascade.py` chains PCAP -> Zeek -> 60 s windows -> Tier 0 (optional) -> Tier 1 gate -> Tier 2 LLM (`model/stage2/infer.py`).

- On CIC-IDS2017 Wednesday, `cascade.py` now defaults to the held-out cross-day gate (`cic_run`): it clears 62% of windows as benign and escalates 38% (confirmed `clear_rate` 0.615 over the 5,453 Wednesday windows via `--no-stage2`). The in-sample stratified gate (`cic_strat`) clears 69%; both clear rates feed the latency note below.
- In a 40-window multi-day run (not Wednesday-only) using the class-balanced Stage-2 checkpoint, 24 windows cleared at the gate and 16 escalated; the LLM flagged 3 malicious windows (`T1071.001`, `T1595`, `T1499`), including 2 low-probability windows (`p=0.02`, `0.006`) escalated by heuristic overrides (`high_dns_entropy`, `periodic_beacon`).
- Offline mode (`--no-stage2`) runs Tiers 0-1 without Tinker; `--windows` skips Zeek.

---

## Latency (`scripts/benchmark_latency.py`)

Measured wall-clock on a 10-core M-series Mac:

| Tier | Latency | Notes |
| --- | --- | --- |
| Tier 1 (LightGBM gate) | ~6.7 us/window amortized (150k/s batch); ~0.6 ms single-call | single-call includes Python/pandas overhead |
| Tier 0 (Suricata) | ~4-5 s fixed startup | rule-load dominated on small PCAPs |
| Tier 2 (LLM) | ~4.3 s/window | hosted Tinker round-trip + rate limiting |

With the default held-out cross-day gate clearing 62% at Tier 1, mean per-window cascade latency drops from 4.29 s (LLM on all windows) to ~1.63 s (~2.6x), by the arithmetic 0.38 × 4.29 s. The in-sample stratified gate clears 69%, giving ~1.33 s (~3.2x). Both are derived from the logged 4.29 s Tier-2 cost and the respective clear rates.

---

## Evasion and Leakage Audit (`scripts/evasion_audit.py`)

Two probes measure how perturbing derived window features changes Stage-1 *escalation recall* (does the gate still route the window to Stage 2?).

**Held-out cross-day** (`reports/evasion_audit_heldout.json`): the 72 malicious Wednesday windows (the cross-day test day) scored by the `cic_run` gate, which never saw Wednesday. Baseline escalation recall is **0.889** (8 of 72 missed), consistent with the 11.1% cross-day gate miss rate above and well below the in-sample figure.

| Tactic | Escalation recall (held-out) |
| --- | --- |
| baseline | 0.889 |
| jitter | 0.917 |
| packet padding | 0.903 |
| decoy flows | 0.931 |
| DNS splitting | 0.889 |
| low-and-slow | 0.861 |

| Feature zeroed | Escalation recall (held-out) |
| --- | --- |
| flow_count | 0.458 |
| duration_max | 0.722 |
| failed_conn_ratio | 0.806 |
| dns_max_entropy | 0.889 |
| resp_bytes_sum | 0.889 |
| orig_bytes_sum | 0.944 |
| iat_cv | 0.986 |

Only low-and-slow reduces escalation below baseline (0.861); perturbations that raise flow or inter-arrival features make a window look *more* anomalous and escalate more often. Zeroing `flow_count` is the most damaging (0.458), so the cross-day gate leans heavily on flow count. `iat_cv` zeroed reads 0.986 because `iat_cv=0` is perfect periodicity, which trips the `periodic_beacon` heuristic rather than ablating the feature.

**Full-set robustness** (`reports/evasion_audit.json`, in-distribution): all 891 malicious windows scored by the stratified `cic_strat` gate (in-sample for ~90% of them). Escalation recall stays flat and high (baseline 0.987; jitter/padding 0.987; DNS-split 0.988; decoy 0.967; low-and-slow 0.948; feature-zeroing 0.945-1.00), a stability check on the stratified gate rather than a generalization measure. The held-out table above is the honest result.

---

## Stage-2 Ablation: LightGBM vs. LLM (`scripts/ablation_llm_vs_tree.py`)

Evaluated on the same 100 held-out Wednesday windows using the 19 Stage-1 features (verdict head + MITRE multiclass head). The tree is a fair baseline: `class_weight="balanced"` with its decision threshold tuned for F1 on a held-out 15% slice of train (not an unweighted 0.5-threshold tree).

| Stage-2 model | Verdict F1 | MITRE accuracy | Evidence F1 |
| --- | --- | --- | --- |
| LightGBM, CIC-only (balanced, tuned) | 0.61 | 0.10 | n/a |
| LightGBM, balanced CIC+UNSW (tuned) | 0.38 | 0.22 | n/a |
| LLM, CIC-only (SFT-e3) | 0.99 | 0.13 | 0.89 |
| LLM, balanced CIC+UNSW | 0.91 | 0.84 | 0.96 |

With a fair, class-balanced, threshold-tuned tree the verdict gap narrows (the CIC-only tree reaches 0.61 F1 at threshold 0.40, up from 0.22 for the naive 0.5-threshold tree), but the LLM still leads on verdict F1 in both regimes. The durable gap is attribution and evidence: the best tree reaches 0.22 MITRE accuracy against the LLM's 0.84, and the window-level tree produces no per-flow evidence at all.

---

## Prompt-Injection Defense

- **Structural (`tests/test_prompt_injection.py`):** Four payloads embedded in TLS SNI and DNS query names (imperative override, dotted variant, hyphenated long label, JSON/markup break-out) pass through `pipeline/serialize.py` and `WindowTokenizer`. Every payload reduces to `DOMAIN_k(labels=...,len=...,ent=...,tld=other)` with zero leaked words. Unit test suite: 54 tests collected.
- **Behavioral (`scripts/check_injection_behavior.py`):** Appending raw injection imperatives directly to serialized prompts (bypassing the sanitizer) can flip verdicts to `BENIGN` or cause JSON parse failures.
