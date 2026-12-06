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

    import time

    import tinker

    def _sampler_path(sw) -> str:
        return (getattr(sw, "path", None) or getattr(sw, "checkpoint_path", None)
                or getattr(sw, "name", None) or str(sw))

    def _save(tc, epoch_done: int, done: bool) -> str:
        # Overwrite a single state checkpoint (bounded storage, resumable) + sampler
        # weights for eval; durable TTL survives idle gaps between windows.
        state_path = _sampler_path(
            tc.save_state(args.name, ttl_seconds=args.ttl, overwrite=True).result())
        sp = _sampler_path(tc.save_weights_for_sampler(
            f"{args.name}-e{epoch_done}", ttl_seconds=args.ttl).result())
        (Path(args.out) / "sft_done.json").write_text(json.dumps(
            {"name": args.name, "examples": len(data), "epochs_done": epoch_done,
             "epochs_total": args.epochs, "sampler_path": sp,
             "state_path": state_path, "ttl_seconds": args.ttl, "complete": done}))
        return sp

    Path(args.out).mkdir(parents=True, exist_ok=True)
    sc = tinker.ServiceClient()
    # Resume across 2h background windows: pick up the saved optimizer state if given.
    if args.resume_from:
        tc = sc.create_training_client_from_state(args.resume_from).result()
        print(f"resumed from {args.resume_from}")
    else:
        tc = sc.create_lora_training_client(base_model=BASE_MODEL, rank=args.rank).result()
    start = time.monotonic()
    sampler_path = None
    for epoch in range(args.start_epoch, args.epochs):
        random.Random(args.seed + epoch).shuffle(data)
        for i in range(0, len(data), args.batch_size):
            tc.forward_backward(data[i:i + args.batch_size], loss_fn="cross_entropy").result()
            tc.optim_step(adam_params=tinker.AdamParams(learning_rate=args.lr)).result()
        sampler_path = _save(tc, epoch + 1, done=(epoch + 1 == args.epochs))
        print(f"epoch {epoch + 1}/{args.epochs} complete; sampler_path={sampler_path}")
        # Stop before the background time cap so state is saved for the next window.
        if (time.monotonic() - start) / 60.0 >= args.max_minutes and epoch + 1 < args.epochs:
            print(f"time budget {args.max_minutes}m reached after epoch {epoch + 1}; "
                  f"resume next window with --resume-from tinker-state://{args.name} "
                  f"--start-epoch {epoch + 1}")
            return
    print(f"SFT complete. sampler_path={sampler_path} (TTL {args.ttl}s)")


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
    p.add_argument("--ttl", type=int, default=604800,
                   help="checkpoint TTL seconds (default 7d, survives idle gaps)")
    p.add_argument("--resume-from", default=None, help="state path to resume (next window)")
    p.add_argument("--start-epoch", type=int, default=0, help="epoch to resume at")
    p.add_argument("--max-minutes", type=float, default=95.0,
                   help="stop and save before the background time cap; resume next window")
    p.add_argument("--dry-run", action="store_true", help="build Datums only; no Tinker calls")
    train(p.parse_args())


if __name__ == "__main__":
    main()
