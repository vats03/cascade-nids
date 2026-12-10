# Fine-tuning Inkling-2-Mini on Tinker (teaching guide)

This explains, end to end, how Stage 2 is trained: what the tools are, what you have to
do yourself, what the code does, and why. Grounded in the real Tinker SDK v0.42.0
(introspected, not from memory).

## 0. The one-sentence version

Tinker runs the heavy GPU training in the cloud for free (for this model); your Mac only
sends batches of tokenized examples and receives gradients and, at the end, a small LoRA
adapter file you keep locally.

## 1. What each piece is, and why

- **Tinker** (Thinking Machines Lab): a hosted training API. You never rent a GPU or manage
  CUDA. You call `forward_backward` and `optim_step` from Python; their servers do the math.
  We use it because the M1 Max cannot train a 26B model and the free tier for
  `Inkling-2-Mini` costs $0 for training and sampling.
- **LoRA (Low-Rank Adaptation)**: instead of updating all 26B weights, you train small
  "adapter" matrices (rank 32 here) added alongside the frozen base. Why: the adapter is a
  few MB (cheap to store and move), training is far lighter, and you can swap adapters.
  On Tinker this is just `create_lora_training_client(..., rank=32)`. (QLoRA, 4-bit base
  on your own GPU, is only relevant for the *local fallback*; on Tinker you don't manage
  quantization.)
- **SFT (Supervised Fine-Tuning)**: show the model (input window -> correct JSON verdict)
  pairs and train it to reproduce the JSON. Why first: it teaches the output *format* and
  the basic mapping. Loss is computed only on the completion tokens (the JSON), not the
  prompt.
- **GRPO / RLVR (Reinforcement Learning with Verifiable Rewards)**: after SFT, sample
  several answers per window, score each with a deterministic Python function (our
  `model/stage2/verifiers.py`), and push the policy toward higher-scoring answers. Why:
  it optimizes what we actually care about (correct verdict, no false positives, evidence
  flows that really exist, valid MITRE id) rather than just imitating templates, and the
  reward is a program, so there is no subjective reward model to train.

## 2. What YOU must do (I cannot do these for you)

1. Create a Tinker account at the Thinking Machines Lab console (sign-up + terms).
2. Fund the prepaid balance. The docs say an account needs a **positive balance** to use
   the free tier; confirm the current minimum and whether any deposit is required on the
   billing page. Do not spend more than you intend; the free tier is for this model only.
3. Get an API key and, on your Mac, either run `uv run tinker auth login` or set
   `export TINKER_API_KEY=...`. Do NOT paste the key in chat; if I need it in the cloud
   session I'll trigger a secure prompt.

If the free tier turns out not to be available to you, stop: we fall back (Section 7).

## 3. What the code does (grounded in the real SDK)

```python
import tinker
sc = tinker.ServiceClient()
tc = sc.create_lora_training_client(
    base_model="thinkingmachines/Inkling-2-Mini:peft:65536:free", rank=32).result()

# SFT loop (model/stage2/train_sft.py)
for batch in batches:                       # batch: list[tinker.Datum]
    tc.forward_backward(batch, loss_fn="cross_entropy").result()
    tc.optim_step(adam_params=tinker.AdamParams(learning_rate=1e-4)).result()

tc.save_state("sft-v1")                      # for resuming into GRPO
sampling = tc.save_weights_and_get_sampling_client("sft-v1").result()   # export + sample
```

- `forward_backward(data, loss_fn, loss_fn_config)` sends a batch and accumulates
  gradients; `optim_step(adam_params=...)` applies them. Both return futures; call
  `.result()`.
- `save_weights_and_get_sampling_client(...)` gives a `SamplingClient` whose `.sample(...)`
  generates completions, used for GRPO rollouts.
- `create_training_client_from_state(state)` resumes from the SFT checkpoint for GRPO.
- After training, download the adapter and delete remote checkpoints (storage is free up
  to 100 GB / 100 checkpoints per org, but keep the balance clean).

The one spot to confirm against the installed `tinker-cookbook`/`tml-renderers` when we
run: how a chat example becomes a `tinker.Datum` (prompt masked, completion scored). The
cookbook provides a renderer for exactly this (`render_for_sft`); `train_sft.py` marks
that call so we wire the real one in at run time rather than guessing it now.

## 4. The data (built before any training)

`model/stage2/build_sft_data.py` turns our escalated windows into chat JSONL:
- **System prompt**: "You are a network triage analyst. Output only JSON matching the
  schema." (schema in `model/stage2/schema.py`.)
- **User**: the sanitized serialized window (tokens, not raw IPs/domains, so no prompt
  injection).
- **Assistant (target)**: the correct JSON (verdict, severity, attack_tier, MITRE id,
  evidence_flows from the labels; reasoning from a deterministic template over the
  window's features). The templated reasoning is stated honestly in the README.

## 5. GRPO reward and loop (model/stage2/verifiers.py, train_grpo.py)

Reward (verifiers.reward): balanced payoffs so recall is not suppressed. +1 correct
verdict, extra -1 for a false positive (not -2), evidence scored by F1 against the
labelled malicious flows (an empty list earns nothing on a malicious window), -1.5 for
citing a flow that is not in the input, +0.5 for a correct MITRE id, parse failure worst
of all (-3). G = 8 rollouts per window; `compute_advantages` normalises reward *within*
each group (group-relative), and groups where every rollout scores the same carry zero
advantage and are dropped (`remove_constant_reward_groups`), so the signal comes from
windows the policy is still inconsistent on. We oversample malicious windows into each
batch (`--malicious-frac`) because they carry most of that variance.

train_grpo.py is grounded in the tinker-cookbook RL API (verified by introspection):
`ProblemEnv`/`ProblemGroupBuilder` build one single-turn env per window and a group of G;
`do_group_rollout_and_filter_constant_reward` samples each group;
`compute_advantages` -> `assemble_training_data` -> `train_step(loss_fn="importance_sampling")`
is one GRPO step. The policy resumes from the SFT state
(`create_training_client_from_state`); per-iteration sampling uses a transient snapshot
(no durable checkpoint slot), and a single resumable `save_state(overwrite=True)` plus an
end-of-run sampler checkpoint keep us inside the free-tier slot budget. Runs are
time-capped (`--max-minutes`) and auto-resume across background windows via grpo_done.json.

What GRPO does here, and what it does not (stated honestly): it optimises the verifiable
reward directly (sharper verdicts, better evidence-flow localisation, fewer hallucinated
citations, fewer false positives), a different objective from SFT's token-level imitation.
It does *not* add knowledge of attack families the training days never contained; the
cross-day MITRE-attribution gap is a data-coverage problem (add datasets), not one GRPO
can close. Because SFT already reaches verdict F1 ~0.99 in-distribution, the honest
expectation is a modest in-distribution gain; GRPO vs SFT is compared on the held-out day.

## 6. How we run it

```bash
uv run python -m model.stage2.build_sft_data --windows "data/windows/*.jsonl" --out data/sft
uv run python -m model.stage2.train_sft --data data/sft/train.jsonl --out checkpoints/sft
# GRPO resumes from the SFT state recorded in sft_done.json; trains on the escalated
# windows' train-day split, holds out Wednesday for eval (same split as SFT):
uv run python -m model.stage2.train_grpo \
  --windows data/windows_cic_escalated.jsonl \
  --sft-done checkpoints/sft_cic/sft_done.json \
  --name grpo-cic-v1 --out checkpoints/grpo \
  --iters 30 --groups 8 --group-size 8
# offline check first (no account, no training): --dry-run builds pool + env + prompt.
```

Stage 3.5 first: before any of this, run the base model with a few examples in the prompt
(no training, no account) on the escalated windows, to see whether fine-tuning is even
worth it.

## 7. Fallback if Tinker is unavailable or not free

- Few-shot the base model (no training) and report that.
- Local LoRA on the M1 Max with MLX or Unsloth on a small model (e.g. a 4B), accepting
  lower capability.
Either keeps the project moving without Tinker.
