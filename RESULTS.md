# Results

All numbers come from logged runs on held-out data. Empty cells are not yet run.

## P2: Tier 1 (LightGBM) first result

- **Dataset:** 6 lab runs (`run_01`..`run_06`), 47 sanitized 60 s windows, one scripted
  implant (malicious) vs one benign generator (benign), same Docker image for both.
- **Split:** by run. train=`run_01..03`, calib=`run_04`, thresh=`run_05`, test=`run_06`.
- **Pipeline:** lab PCAP -> Zeek -> per-host windows -> source-aware label join ->
  19 features -> LightGBM -> prefit isotonic calibration -> 3-way gate.

| Metric | run_06 (held out) |
|---|---|
| PR-AUC | 1.00 |
| Recall @ 1% FPR | 1.00 |
| Gate miss rate | 0.00 |
| Escalation rate | 14.3% (1/7) |

**Interpretation (honest).** PR-AUC 1.0 means the task as currently configured is
trivially separable: one scripted implant vs one benign generator, one class per host.
The test set is also tiny (7 windows). Tier 1 alone already separates the classes with
zero gate miss, so **on this dataset the Stage-2 LLM adds nothing** - the decisive early
experiment. Before the LLM is worth training, the traffic must be made genuinely
ambiguous (see next step). This result validates the end-to-end pipeline, not detection
difficulty.

### Next: make the data hard enough to need Stage 2
- Benign diversity: multiple benign hosts with varied, bursty and periodic patterns.
- Behavioral overlap: benign periodic polling that resembles beaconing.
- Mixed windows: benign + malicious flows from the same host (lateral movement), so a
  window is not cleanly one class.
- Evasion variants folded into some runs (jitter expansion, decoy interleaving,
  low-and-slow) so a fraction of malicious windows land in the uncertain band.
- More runs for a test set with real statistical weight.

## P2b: Tier 1 on the hard dataset (mixed windows, evasion, beacon-like benign)

- **Dataset:** 6 runs, 101 windows, 4 client hosts: bursty benign (workstation),
  beacon-like benign (poller), pure malicious (implant), and a compromised host that
  mixes benign work with low-rate C2. Evasion modes (none/jitter/decoy/slow) varied per run.

| Metric | run_06 (held out, slow evasion) |
|---|---|
| PR-AUC | 1.00 |
| Recall @ 1% FPR | 1.00 |
| Gate miss rate | 0.00 |
| Escalation rate | 0.0% |

**Finding (evidence-backed).** The binary verdict is still trivial. Top features are
`byte_ratio` and `unique_dst_ips`: every malicious window contacts a second destination
(the C2, port 8443), so `unique_dst_ips` goes 1 to 2 and the tree separates perfectly,
including the mostly-benign compromised windows. The beacon-like poller stays benign
because it never contacts a second host, so periodicity alone does not fool the tree.

**Conclusion.** On flow-window features, a calibrated tree is a near-perfect binary
detector here, consistent with the NIDS literature. The LLM's value is therefore NOT the
binary verdict. It is triage on malicious/escalated windows: localizing the few malicious
flows inside a mostly-benign (compromised) window (evidence grounding), attributing the
MITRE technique, and explaining. The tree gives only a window score and cannot do these.

## P2c: Tier 1 on CIC-IDS2017 (real public benchmark, headline)

- **Dataset:** CIC-IDS2017, all 5 days via the HF mirror, Zeek -> 60 s per-host windows ->
  19 features, labels joined from the CICFlowMeter CSVs (5-tuple trust; CSV timestamps are
  unreliable). 26,685 windows, 891 malicious (3.3%). PCAPs streamed and deleted after Zeek.
- **Two splits reported** (train.py `--split`): stratified = standard in-distribution CIC
  split (all attack types in train and test; optimistic, shares days); run = cross-day
  (train on some days, test on a day whose attack types were never trained on).

| Metric | In-distribution (stratified) | Cross-day (generalization) |
|---|---|---|
| PR-AUC | 0.65 | 0.10 |
| Recall @ 1% FPR | 0.28 | 0.00 |
| Gate miss rate | 2.2% | 11.1% |
| Benign cleared by Stage 1 | 68% | 62% |
| Escalated to Stage 2 | 34% | 38% |

Cross-day split: train=Fri(DDoS/PortScan/Bot)+Mon(benign), calib=Thu, thresh=Tue, test=Wed(DoS).

**Finding.** In-distribution, a calibrated tree on generic flow-window features detects
known attack types only moderately (PR-AUC 0.65; 28% of attacks caught at a 1% false-alarm
rate), not the inflated ~0.99 that leaky random-flow splits report. Across days it fails to
generalize to unseen attack types (PR-AUC 0.10, recall@1%FPR 0.0), consistent with Arp et
al. and Apruzzese et al. on ML-NIDS overfitting. This is the honest motivation for Stage 2:
the tree does not trivially win on real data, and the testable question is whether an LLM
reasoning over the flow sequence generalizes across attack types better than the tree. The
cascade clears ~65% of benign at Stage 1 and escalates ~35% (most attacks) to the LLM.

## P4: Stage 2 (fine-tuned Inkling-2-Mini) first result

- **Model:** Inkling-2-Mini, LoRA rank 32, SFT 2 epochs (of 3; cut by the free-tier 2h
  cap, epoch-2 adapter used), batch 16, lr 1e-4, temperature 0.0 at inference.
- **Train data:** 2,500 balanced escalated windows from CIC-2017 days Fri/Mon/Thu/Tue.
- **Eval:** 100 held-out windows from **Wednesday** (72 malicious / 28 benign), a day whose
  attacks were NOT in SFT training. Balanced subset, not the ~3% natural base rate.

| Metric | Base (zero-shot) | Base (4-shot) | Fine-tuned (SFT e2) |
|---|---|---|---|
| JSON validity | 0.00 | 0.19 | 1.00 |
| Verdict F1 | 0.00 | 0.10 | 0.99 |
| Verdict precision / recall | - / 0.00 | 0.40 / 0.06 | 0.99 / 0.99 |
| Evidence F1 (flow localization) | - | 0.67 | 0.94 |
| MITRE accuracy | - | 0.25* | 0.10 |
| Hallucination rate | - | 0.00 | 0.00 |

*4-shot MITRE is 1 of 4 valid predictions (noise); it also exceeds the fine-tune only
because the base's general knowledge covers Wednesday's unseen technique (T1499).

**Finding.** On a held-out day where the Tier-1 tree failed to generalize (cross-day
PR-AUC 0.10), the fine-tuned LLM reaches verdict F1 0.99 and localizes the malicious flows
at 0.94 F1 with zero hallucinations. The fair baselines show this is almost entirely due to
fine-tuning: zero-shot the base never emits the schema (0% valid; it reasons the whole
budget without answering), and even 4-shot prompting reaches only 19% valid / verdict F1
0.10. So SFT is the difference between unusable and reliable structured triage, and the LLM
generalizes detect-and-localize across attack types far better than the gradient-boosted
tree. MITRE technique attribution stays low (0.10) because Wednesday's dominant technique
(T1499) never appears in SFT training, the same unseen-type gap, fixable by broadening
training coverage (more datasets). Caveats: balanced eval subset (not base-rate), SFT epoch
2 of 3, 100 windows.
