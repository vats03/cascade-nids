"""Stage-2 SFT on Tinker (grounded in tinker 0.42.0 + tinker-cookbook; see docs/TRAINING.md).

Data path (no account needed, runs under --dry-run):
  messages -> tinker_cookbook renderer 'tml_v0' -> conversation_to_datum(
      train_on_what=LAST_ASSISTANT_MESSAGE)  # prompt masked, loss only on the JSON
Training loop (needs Tinker auth: `tinker auth login`):
  tc = ServiceClient().create_lora_training_client(base_model, rank).result()
  tc.forward_backward(batch, loss_fn="cross_entropy").result(); tc.optim_step(adam_params=...)
  tc.save_state(...); tc.save_weights_and_get_sampling_client(...)  # export, then delete remote
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

RENDERER_NAME = "tml_v0"
TOKENIZER_MODEL = "thinkingmachines/Inkling-2-Mini"   # tml-renderers tokenizer key
BASE_MODEL = "thinkingmachines/Inkling-2-Mini:peft:65536:free"   # free-tier LoRA training id


def load_examples(path: str) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def build_datums(examples: list[dict], max_length: int):
    """messages -> list[tinker.Datum], prompt masked. Imports happen here so --help and
    argument errors do not require the heavy ML stack."""
    from tinker_cookbook import renderers, supervised, tokenizer_utils
    from tinker_cookbook.renderers import Message, TrainOnWhat

    tok = tokenizer_utils.get_tokenizer(TOKENIZER_MODEL)
    renderer = renderers.get_renderer(RENDERER_NAME, tok)
    data = []
    for ex in examples:
        msgs = [Message(role=m["role"], content=m["content"]) for m in ex["messages"]]
        data.append(supervised.conversation_to_datum(
            msgs, renderer, max_length=max_length,
            train_on_what=TrainOnWhat.LAST_ASSISTANT_MESSAGE))
    return data


def train(args) -> None:
    examples = load_examples(args.data)
    data = build_datums(examples, args.max_length)
    print(f"built {len(data)} training Datums with renderer '{RENDERER_NAME}'")

    if args.dry_run:
        print("dry-run OK: data path works with no Tinker account. "
              f"first datum type={type(data[0]).__name__}")
        return

    import tinker

    def _sampler_path(sw) -> str:
        return (getattr(sw, "path", None) or getattr(sw, "checkpoint_path", None)
                or getattr(sw, "name", None) or str(sw))

    Path(args.out).mkdir(parents=True, exist_ok=True)
    sc = tinker.ServiceClient()
    tc = sc.create_lora_training_client(base_model=BASE_MODEL, rank=args.rank).result()
    sampler_path = state_name = None
    for epoch in range(args.epochs):
        random.Random(args.seed + epoch).shuffle(data)
        for i in range(0, len(data), args.batch_size):
            batch = data[i:i + args.batch_size]
            tc.forward_backward(batch, loss_fn="cross_entropy").result()
            tc.optim_step(adam_params=tinker.AdamParams(learning_rate=args.lr)).result()
        # Storage hygiene (Tinker free tier: 100 GB / 100 checkpoints):
        # - sampler weights every epoch (safety + eval), with a TTL so they auto-expire;
        # - the heavy optimizer state only at the final epoch (needed only to resume into
        #   GRPO), also with a TTL. So a mid-run stop still leaves a usable adapter, and
        #   nothing lingers past the TTL.
        name = f"{args.name}-e{epoch + 1}"
        final = (epoch + 1 == args.epochs)
        if final:
            tc.save_state(name, ttl_seconds=args.ttl).result()
            state_name = name
        sampler_path = _sampler_path(
            tc.save_weights_for_sampler(name, ttl_seconds=args.ttl).result())
        (Path(args.out) / "sft_done.json").write_text(json.dumps(
            {"name": name, "examples": len(data), "epochs_done": epoch + 1,
             "epochs_total": args.epochs, "sampler_path": sampler_path,
             "state_name": state_name, "ttl_seconds": args.ttl}))
        print(f"epoch {epoch + 1}/{args.epochs} complete; sampler_path={sampler_path}")
    print(f"SFT complete as '{args.name}'. sampler_path={sampler_path}\n"
          f"Checkpoints carry a {args.ttl}s TTL; delete sooner with `tinker checkpoint "
          f"delete` to free the free-tier quota (docs/TRAINING.md).")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--data", required=True, help="SFT jsonl from build_sft_data")
    p.add_argument("--out", default="checkpoints/sft")
    p.add_argument("--name", default="sft-v1")
    p.add_argument("--rank", type=int, default=32)
    p.add_argument("--lr", type=float, default=1e-4)
    p.add_argument("--epochs", type=int, default=3)
    p.add_argument("--batch-size", type=int, default=8)
    p.add_argument("--max-length", type=int, default=8192)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--ttl", type=int, default=21600, help="checkpoint TTL seconds (auto-expire)")
    p.add_argument("--dry-run", action="store_true", help="build Datums only; no Tinker calls")
    train(p.parse_args())


if __name__ == "__main__":
    main()
