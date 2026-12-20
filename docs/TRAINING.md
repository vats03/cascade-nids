# Stage-2 Training: Fine-Tuning Inkling-2-Mini on Tinker

Stage 2 fine-tunes `thinkingmachines/Inkling-2-Mini:peft:65536:free` with LoRA (rank 32) on Tinker SDK `v0.42.0`. Gradient updates and hosted sampling run on Tinker's API while the local host handles dataset generation, tokenization, and state manifests.

## 1. Prerequisites

Install the LLM extras and authenticate with Tinker:

```bash
uv sync --extra llm
uv run tinker auth login
# or
export TINKER_API_KEY="your-api-key"
```

## 2. Dataset Format

`model/stage2/build_sft_data.py` converts escalated Tier-1 flow windows into chat JSONL records rendered to prompt-masked `tinker.Datum` objects (`tinker-cookbook` / `tml-renderers`, `TrainOnWhat.LAST_ASSISTANT_MESSAGE`). For combined CIC-IDS2017 + UNSW-NB15 training, use `model/stage2/build_combined_sft.py` (raw count mix) or `model/stage2/build_balanced_combined.py` (per-technique cap; used for the recommended checkpoint):

* **System:** `SYSTEM` constant in `model/stage2/build_sft_data.py` instructing JSON-only output matching `model/stage2/schema.py`.
* **User:** Sanitized serialized window (`pipeline/serialize.py`) using positional tokens (`INTERNAL_HOST_k`, `EXTERNAL_IP_k`) for IPs and structural descriptors (`DOMAIN_k`, label count, length, first-label entropy, allowlisted TLD or `other`) for TLS SNI and DNS names.
* **Assistant (target):** Ground-truth JSON (`verdict`, `severity`, `attack_tier`, `mitre_technique`, `evidence_flows`) paired with a deterministic feature-based `reasoning` template.

## 3. Training Stages

### Supervised Fine-Tuning (`model/stage2/train_sft.py`)

Runs completion-masked cross-entropy training (default `--lr 1e-4`, `--batch-size 8`, `--epochs 3`, `--rank 32`, `--max-length 8192`) and writes a state manifest (`sft_done.json`) containing `state_path` and `sampler_path`. `sft_done.json` is passed directly to `model/cascade.py --stage2-done` for inference or to `train_grpo.py --sft-done` for RL initialization.

### GRPO Alignment (`model/stage2/train_grpo.py`, `model/stage2/verifiers.py`)

Resumes from an SFT checkpoint via `create_training_client_from_state` and updates the policy using deterministic Python verifiers (`verifiers.reward`):

* **Parse failure:** `-3.0`
* **Verdict:** `+1.0` if correct, `-1.0` if incorrect; `-1.0` additional penalty for false positives (`MALICIOUS` on `BENIGN`)
* **Hallucinated flow ID:** `-1.5` if any cited index is outside `1..n_flows`
* **Evidence flows (`MALICIOUS` gold only):** `+0.5 * evidence_f1(cited, gold)`
* **MITRE technique (`MALICIOUS` gold only):** `+0.5` for exact match

GRPO improves undertrained SFT policies (higher evidence F1 and fewer false positives), but yields no net gain once SFT saturates the reward (see `RESULTS.md`). The recommended Stage-2 checkpoint is class-balanced SFT without GRPO.

**Rollout and State Handling:**

* Samples `G = 8` rollouts per window (`ProblemEnv`, `ProblemGroupBuilder`) and drops zero-variance groups (`remove_constant_reward_groups`).
* Oversamples malicious windows per batch (`--malicious-frac`, default `0.5`) and updates with `train_step(loss_fn="importance_sampling")`.
* Uses transient snapshots for per-iteration sampling and `save_state(overwrite=True)` with `grpo_done.json` for time-capped runs (`--max-minutes`) and resumption.
* Prune superseded remote checkpoints to stay within org storage quotas (100 GB / 100 checkpoints); keep checkpoints referenced by active `sft_done.json` or `grpo_done.json` manifests used for hosted sampling.

## 4. Running the Pipeline

```bash
# 1. Build SFT chat JSONL from escalated windows
#    (For the recommended class-balanced CIC+UNSW split, use model.stage2.build_balanced_combined)
uv run python -m model.stage2.build_sft_data \
  --windows "data/windows/*.jsonl" \
  --out data/sft

# 2. Run SFT
uv run python -m model.stage2.train_sft \
  --data data/sft/train.jsonl \
  --out checkpoints/sft

# 3. Optional: run GRPO from a saved SFT checkpoint
uv run python -m model.stage2.train_grpo \
  --windows data/windows_cic_escalated.jsonl \
  --sft-done checkpoints/sft/sft_done.json \
  --name grpo-cic-v1 \
  --out checkpoints/grpo \
  --iters 30 --groups 8 --group-size 8
```

Pass `--dry-run` to `train_sft` or `train_grpo` to validate splits, tokenization, and environment setup locally without remote API calls.
