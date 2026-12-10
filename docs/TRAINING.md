# Stage-2 Training: Fine-Tuning Inkling-2-Mini on Tinker

This document covers the Stage-2 SFT and GRPO training pipeline built on Tinker SDK `v0.42.0`. Training runs remotely on Tinker's hosted API (`thinkingmachines/Inkling-2-Mini:peft:65536:free`), while the local host handles tokenization, batch dispatch, and final LoRA adapter storage.

## 1. Pipeline Overview

* **Tinker API:** Hosted training backend that executes `forward_backward` and `optim_step` remotely, removing local GPU memory limits for a 26B-parameter model.
* **LoRA (rank 32):** Adapts frozen base weights via low-rank matrices (`create_lora_training_client(..., rank=32)`), producing a compact adapter checkpoint for local export and merging.
* **Supervised Fine-Tuning (SFT):** Trains on `(window -> JSON verdict)` pairs with cross-entropy loss masked to completion tokens only, establishing schema compliance and baseline classification.
* **GRPO / RLVR:** Samples multiple rollouts per window after SFT, scores outputs with deterministic Python verifiers (`model/stage2/verifiers.py`), and updates the policy via group-relative advantages without a learned reward model.

## 2. Prerequisites & Setup

1. Create an account in the Thinking Machines Lab console.
2. Confirm billing requirements on the account dashboard (a positive prepaid balance is required to access the free tier for `Inkling-2-Mini`).
3. Authenticate locally via CLI or environment variable:
   ```bash
   uv run tinker auth login
   # or
   export TINKER_API_KEY="your-api-key"
   ```

## 3. SDK Integration

```python
import tinker

sc = tinker.ServiceClient()
tc = sc.create_lora_training_client(
    base_model="thinkingmachines/Inkling-2-Mini:peft:65536:free",
    rank=32,
).result()

# SFT loop (model/stage2/train_sft.py)
for batch in batches:  # batch: list[tinker.Datum]
    tc.forward_backward(batch, loss_fn="cross_entropy").result()
    tc.optim_step(adam_params=tinker.AdamParams(learning_rate=1e-4)).result()

tc.save_state("sft-v1")  # checkpoint for resuming into GRPO
sampling = tc.save_weights_and_get_sampling_client("sft-v1").result()  # export + sample
```

* `forward_backward(data, loss_fn, loss_fn_config)` accumulates gradients and `optim_step(adam_params=...)` applies parameter updates; both return futures resolved with `.result()`.
* `save_weights_and_get_sampling_client(...)` returns a `SamplingClient` whose `.sample(...)` method generates GRPO rollouts.
* `create_training_client_from_state(state)` initializes GRPO from the saved SFT checkpoint.
* Chat examples are converted into prompt-masked `tinker.Datum` objects via `render_for_sft` (`tinker-cookbook` / `tml-renderers`) inside `model/stage2/train_sft.py`.
* Download the final adapter and delete remote checkpoints after export to stay within org storage limits (100 GB / 100 checkpoints).

## 4. Dataset Format

`model/stage2/build_sft_data.py` converts escalated flow windows into chat JSONL records:

* **System:** `"You are a network triage analyst. Output only JSON matching the schema."` (schema defined in `model/stage2/schema.py`).
* **User:** Sanitized serialized window using opaque positional tokens instead of raw IPs or domains.
* **Assistant (target):** Ground-truth JSON containing `verdict`, `severity`, `attack_tier`, `mitre_technique`, and `evidence_flows`, paired with a deterministic feature-based `reasoning` template.

## 5. GRPO Reward & Training Loop

Implemented in `model/stage2/verifiers.py` and `model/stage2/train_grpo.py`.

### Verifier Reward (`verifiers.reward`)
* **Parse failure:** `-3.0`
* **Verdict:** `+1.0` correct, with an additional `-1.0` penalty for false positives (capped at `-1.0` rather than `-2.0` to protect recall)
* **Evidence flows:** F1 score against labeled malicious flows (empty list scores `0` on malicious windows); `-1.5` penalty for citing flow IDs absent from the input
* **MITRE technique:** `+0.5` for exact match

### Rollout & Update Mechanics
* Samples `G = 8` rollouts per window via `ProblemEnv`, `ProblemGroupBuilder`, and `do_group_rollout_and_filter_constant_reward`.
* `compute_advantages` normalizes rewards within each group; zero-variance groups are dropped via `remove_constant_reward_groups`. Malicious windows are oversampled per batch (`--malicious-frac`) to maintain reward variance.
* Updates execute via `assemble_training_data` followed by `train_step(loss_fn="importance_sampling")`.
* Resumes from the SFT state via `create_training_client_from_state`. Per-iteration sampling uses transient snapshots to avoid consuming durable checkpoint slots, while `save_state(overwrite=True)` and `grpo_done.json` handle time-capped runs (`--max-minutes`) and automatic resumption.

### Training Scope
GRPO optimizes the verifiable objective directly (verdict accuracy, evidence-flow localization, citation validity, and false-positive reduction) rather than token-level imitation. It cannot synthesize attack families absent from the training split; cross-day MITRE attribution gaps require broader dataset coverage. Because SFT already reaches ~0.99 verdict F1 in-distribution, GRPO is benchmarked against SFT primarily on the held-out evaluation day.

## 6. Running the Pipeline

Evaluate a few-shot baseline on the base model over escalated windows before launching fine-tuning to establish a non-trained reference point.

```bash
# 1. Build SFT chat JSONL from escalated windows
uv run python -m model.stage2.build_sft_data \
  --windows "data/windows/*.jsonl" \
  --out data/sft

# 2. Run SFT
uv run python -m model.stage2.train_sft \
  --data data/sft/train.jsonl \
  --out checkpoints/sft

# 3. Run GRPO from the saved SFT state (trains on train-day split, holds out Wednesday)
uv run python -m model.stage2.train_grpo \
  --windows data/windows_cic_escalated.jsonl \
  --sft-done checkpoints/sft_cic/sft_done.json \
  --name grpo-cic-v1 \
  --out checkpoints/grpo \
  --iters 30 --groups 8 --group-size 8
```

Pass `--dry-run` to `train_grpo` to validate pool construction, environment setup, and prompt formatting locally without remote API calls.

## 7. Local Fallback

If Tinker is unavailable or outside budget:
* Run few-shot prompting directly against the base model without fine-tuning.
* Run local LoRA fine-tuning on Apple Silicon (MLX or Unsloth) with a smaller base model (e.g., 4B parameters).
