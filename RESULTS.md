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
