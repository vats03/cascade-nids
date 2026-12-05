# Project Plan: Tiered Network Threat Detector (fully virtual, $0)

An ML Security project centered on a fine-tuned LLM for triage and MITRE attribution
of agentic and commodity malcode. Runs entirely on one Mac with free, open-source
software. No hardware, no paid licenses. The one-time $1 Tinker balance from the
original budget covers LLM training.

## 1. Architecture

Tiered detection. Each tier does only what it can at its own speed, so every
performance word maps to a tier that actually delivers it.

```
          +-----------------  macOS (M1 Max)  -----------------+
          |                                                     |
          |   Linux VM (Colima/Lima, free) = the "sensor"       |
          |   +----------------------------------------------+  |
          |   |  Docker lab  -->  virtual bridge (veth)       | |
          |   |                       |                        | |
          |   |  Tier 0  Suricata + ET rules  per-packet  us  | |
          |   |                       | passes                 | |
          |   |  Tier 1  Zeek > LightGBM      per-flow    ms  | |
          |   |                       | escalate 5-15%         | |
          |   +-----------------------+------------------------+ |
          |                           | JSONL over local socket  |
          |   Analysis (host, local)  v                          |
          |   Tier 2  Inkling-2-Mini LoRA  per-window  seconds   |
          |           verdict + MITRE + evidence (OFF blocking)  |
          |                           |                          |
          |           SQLite > FastAPI > Streamlit dashboard     |
          +-----------------------------------------------------+

  Training (separate, online): Mac host > Tinker free tier > SFT/GRPO
  > export LoRA > merge+quantize GGUF > load into local Tier 2
```

**Core rule:** the LLM is never in the blocking path. Tiers 0 and 1 decide in real
time; the LLM asynchronously triages and attributes the small escalated slice.

## 2. Claims, stated honestly

| Claim | How delivered | How reported |
|---|---|---|
| Microsecond | Suricata per-packet verdict in the VM (eBPF/XDP optional stretch) | "Per-packet verdict ~N us, measured, virtual interface" |
| Line-rate | `tcpreplay` into the veth at rising rate | "Sustained N Gbps at 0% drop on a virtual interface" |
| Air-gapped | Lab net `internal: true`, detection path has no internet, model arrives as a file | "Isolated detection segment; model loaded offline" (not a hardware diode) |
| Production-ready | Services + health checks, metrics, tests, measured perf, leakage audit | Real; real-tap/HA deployment is out of scope |
| Leakage-tested | Same-stack data + held-out variant + cross-source + ablation | Numbers in the results table |

## 3. Explicitly out of scope (README will say so)

Live capture off a real network, physical tap/NIC, hardware data-diode, HA failover,
multi-gigabit physical line-rate. Virtual equivalents are measured and labeled as such.

## 4. Data (decides whether results are real)

**Same-stack capture.** Benign `workstation` and malicious `implant` build from one
image (`lab/Dockerfile`) with the same libraries (`lab/common/net.py`), so only
behavior differs, not fingerprint. Capture on the virtual bridge, never the implant
namespace. IP and domain strings are tokenized per window, so the model cannot key on
the C2 address.

- **Agentic/novel malcode:** synthesized in the lab.
- **Commodity malcode:** CIC-IDS2017 (benign + attacks captured together on one
  testbed), with its known label caveats noted.
- **Labels:** implant run-log join on 5-tuple + time (lab); CSV join (CIC). A window is
  MALICIOUS if any flow in it is; its MITRE label is the majority technique of its
  malicious flows.
- **Splits:** by lab run and capture day; one implant variant held out entirely for
  test; plus a cross-source test (train lab / test CIC). Never random flow-level splits.

## 5. Tiers

- **Tier 0 (Suricata):** ET Open rules + known-bad indicators. Deterministic, per-packet
  speed, inline.
- **Tier 1 (LightGBM):** 19 Zeek window features, isotonic-calibrated with
  `FrozenEstimator`, 3-way gate (`tau_low`, `tau_high`) plus heuristic overrides
  (DNS entropy, beacon regularity, protocol pivot). Routes 5-15% to Tier 2.
  Calibration and threshold-picking use separate splits.
- **Tier 2 (Inkling-2-Mini LoRA):** structured JSON (verdict, severity, attack_tier,
  MITRE technique, evidence_flows, reasoning) on escalated windows. Attacker-controlled
  strings are replaced with structural descriptors before the prompt, closing the
  injection channel.

## 6. Model training and offline transfer

SFT, then optional GRPO, on Tinker free tier (`thinkingmachines/Inkling-2-Mini:peft:65536:free`,
LoRA rank 32) > export adapter > merge + quantize to GGUF > load into the local Tier 2
server (llama.cpp). Inference never leaves the Mac. Remote checkpoints deleted after export.

- SFT targets: verdict/severity/MITRE/evidence_flows come from labels; `reasoning` is
  templated from the window's features (stated honestly). Training windows scored with
  out-of-fold Stage-1 predictions so the escalated training set matches deployment.
- Reward (GRPO): parse-failure worst; verdict +1/-1; false-positive extra -1 (milder
  than the original -2 so recall is not suppressed); evidence rewarded by F1 vs labelled
  malicious flows (empty list earns nothing on malicious windows); MITRE +0.5 when
  correct, not applied to BENIGN. G >= 8, drop zero-variance groups, keep a KL term.

## 7. Execution phases (gated, no timeline)

1. **P1 Platform + data:** Colima/Lima VM; same-stack lab; Zeek + label join + sanitize
   -> labeled windows (`data/windows.jsonl`).
2. **P2 Tier 1:** LightGBM + calibration + gate. First real number on the held-out variant.
3. **P3 Tier 0:** Suricata + ET rules; `tcpreplay` line-rate + per-packet latency benchmark.
4. **P4 Tier 2:** few-shot baseline -> SFT -> optional GRPO; must beat the tree on the
   escalated slice.
5. **P5 Integration:** VM sensor pipeline, isolated detection net, offline model load.
6. **P6 Dashboard + replay.**
7. **P7 Evaluation:** ablation, evasion suite, leakage audit, performance benchmark.

### Evaluation (P7)

Ablation on the held-out test set: Tier 1 alone; + second LightGBM on escalated windows
(is an LLM needed?); + few-shot base LLM; + SFT LLM; + SFT+GRPO. Evasion variants on
frozen models: 50% jitter, packet padding, 10x decoy flows, UA rotation + DNS splitting,
low-and-slow. Prompt-injection test (payload in SNI/DNS/UA) should show the LLM never
sees raw strings. Leakage audit: held-out variant, cross-source, feature ablation
(corrupt TTL/sizes and confirm detection holds). All table cells come from logged runs.

## 8. Reproducibility

Seeds for splits, LightGBM, sampling. Pinned base-model revision, deps, Zeek version in
each report. Every experiment writes `reports/<run_id>/{config,metrics}.json`. Unit
tests for serializer, sanitizer, labeller, verifiers.

## 9. Safety

Lab network `internal: true`. Implant is scripted, lab-only, hardcoded lab targets, not
released as a standalone tool. MTA archives (if used) parsed as PCAP only; executables
never run. Forensics maps (real IPs from public data) stay in gitignored `data/`.
CIC-IDS2017 and CTU-13 credited; derived data not republished.

## 10. Limitations (for the README)

Mostly synthetic traffic from one implant family. 60 s windows miss slow multi-day
campaigns. Encrypted Client Hello would hide SNI features. SFT reasoning text is
templated. Line-rate and air-gap are virtual, measured and labeled as such.
