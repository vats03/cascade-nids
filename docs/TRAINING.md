# Stage-2 Training: Fine-Tuning Inkling-2-Mini on Tinker

Stage-2 fine-tunes `thinkingmachines/Inkling-2-Mini:peft:65536:free` with LoRA (rank 32) on Tinker SDK `v0.42.0`. Gradient updates run on Tinker's hosted API while the local host handles dataset generation, tokenization, and final adapter storage.

## 1. Prerequisites

Authenticate with a Thinking Machines Lab account via CLI or environment variable:

```bash
uv run tinker auth login
# or
export TINKER_API_KEY="your-api-key"
```

## 2. Dataset Format

`model/stage2/build_sft_data.py` converts escalated Tier-1 flow windows into chat JSONL records rendered to prompt-masked `tinker.Datum` objects (`tinker-cookbook` / `tml-renderers`):

* **System:** `"You are a network triage analyst. Output only JSON matching the schema."` (schema in `model/stage2/schema.py`).
* **User:** Sanitized serialized window using opaque positional tokens in place of raw IPs and domains.
* **Assistant (target):** Ground-truth JSON (`verdict`, `severity`, `attack_tier`, `mitre_technique`, `evidence_flows`) paired with a deterministic feature-based `reasoning` template.

## 3. Training Stages

### Supervised Fine-Tuning (`model/stage2/train_sft.py`)
Runs completion-masked cross-entropy training (`lr=1e-4`) and writes a resumable state (`sft_done.json`) for GRPO initialization.

### GRPO Alignment (`model/stage2/train_grpo.py`, `model/stage2/verifiers.py`)
Resumes from the SFT checkpoint via `create_training_client_from_state` and updates the policy using deterministic Python verifiers (`verifiers.reward`):

* **Parse failure:** `-3.0`
* **Verdict:** `+1.0` correct; `-1.0` additional penalty for false positives
* **Evidence flows:** F1 against labeled malicious flows (`0` for empty lists on malicious windows); `-1.5` penalty for citing flow IDs absent from the input
* **MITRE technique:** `+0.5` for exact match

**Rollout and State Handling:**
* Samples `G = 8` rollouts per window (`ProblemEnv`, `ProblemGroupBuilder`) and drops zero-variance groups (`remove_constant_reward_groups`).
* Oversamples malicious windows per batch (`--malicious-frac`) and updates with `train_step(loss_fn="importance_sampling")`.
* Uses transient snapshots for per-iteration sampling and `save_state(overwrite=True)` with `grpo_done.json` for time-capped runs (`--max-minutes`) and resumption.
* Delete remote checkpoints after exporting the final LoRA adapter to stay within org storage quotas (100 GB / 100 checkpoints).

## 4. Running the Pipeline

```bash
# 1. Build SFT chat JSONL from escalated windows
uv run python -m model.stage2.build_sft_data \
  --windows "data/windows/*.jsonl" \
  --out data/sft

# 2. Run SFT
uv run python -m model.stage2.train_sft \
  --data data/sft/train.jsonl \
  --out checkpoints/sft

# 3. Run GRPO from the saved SFT checkpoint
uv run python -m model.stage2.train_grpo \
  --windows data/windows_cic_escalated.jsonl \
  --sft-done checkpoints/sft/sft_done.json \
  --name grpo-cic-v1 \
  --out checkpoints/grpo \
  --iters 30 --groups 8 --group-size 8
```

Pass `--dry-run` to `train_grpo` to validate splits, environment setup, and prompt formatting locally without remote API calls.
