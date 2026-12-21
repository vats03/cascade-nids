"""Stage-2 LoRA SFT trainer on Tinker."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

RENDERER_NAME = "tml_v0"
TOKENIZER_MODEL = "thinkingmachines/Inkling-2-Mini"
BASE_MODEL = "thinkingmachines/Inkling-2-Mini:peft:65536:free"


def load_examples(path: str) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def build_datums(examples: list[dict], max_length: int):
    """Convert chat examples into prompt-masked Tinker Datums."""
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
        print(f"dry-run OK: first datum type={type(data[0]).__name__}")
        return

    import time
    import tinker

    def _sampler_path(sw) -> str:
        return (getattr(sw, "path", None) or getattr(sw, "checkpoint_path", None)
                or getattr(sw, "name", None) or str(sw))

    def _save(tc, epoch_done: int, done: bool) -> tuple[str, str]:
        state_path = _sampler_path(
            tc.save_state(args.name, ttl_seconds=args.ttl, overwrite=True).result())
        sp = _sampler_path(
            tc.save_weights_for_sampler(f"{args.name}-e{epoch_done}", ttl_seconds=args.ttl).result())
        (Path(args.out) / "sft_done.json").write_text(json.dumps({
            "name": args.name, "examples": len(data),
            "epochs_done": epoch_done, "epochs_total": args.epochs,
            "sampler_path": sp, "state_path": state_path,
            "ttl_seconds": args.ttl, "complete": done}))
        return state_path, sp

    Path(args.out).mkdir(parents=True, exist_ok=True)
    sc = tinker.ServiceClient()
    if args.resume_from:
        tc = sc.create_training_client_from_state(args.resume_from).result()
        print(f"resumed from {args.resume_from}")
    else:
        tc = sc.create_lora_training_client(base_model=BASE_MODEL, rank=args.rank).result()
    start = time.monotonic()
    sampler_path = None
    for epoch in range(args.start_epoch, args.epochs):
        random.Random(args.seed + epoch).shuffle(data)  # deterministic: resume reproduces the order
        steps = list(range(0, len(data), args.batch_size))
        resume_step = args.start_step if epoch == args.start_epoch else 0
        for si, i in enumerate(steps):
            if si < resume_step:
                continue
            tc.forward_backward(data[i:i + args.batch_size], loss_fn="cross_entropy").result()
            tc.optim_step(adam_params=tinker.AdamParams(learning_rate=args.lr)).result()
            if args.save_every and (si + 1) % args.save_every == 0 and si + 1 < len(steps):
                st = _sampler_path(tc.save_state(args.name, ttl_seconds=args.ttl, overwrite=True).result())
                (Path(args.out) / "sft_done.json").write_text(json.dumps({
                    "name": args.name, "examples": len(data), "epoch": epoch,
                    "step_done": si + 1, "steps_total": len(steps), "state_path": st,
                    "sampler_path": None, "complete": False}))
                print(f"  mid-epoch checkpoint: epoch {epoch} step {si + 1}/{len(steps)} state={st}", flush=True)
        state_path, sampler_path = _save(tc, epoch + 1, done=(epoch + 1 == args.epochs))
        print(f"epoch {epoch + 1}/{args.epochs} complete; sampler_path={sampler_path}", flush=True)
        if (time.monotonic() - start) / 60.0 >= args.max_minutes and epoch + 1 < args.epochs:
            print(f"time limit {args.max_minutes}m reached after epoch {epoch + 1}; "
                  f"resume with --resume-from {state_path} --start-epoch {epoch + 1}")
            return
    print(f"SFT complete. sampler_path={sampler_path} (TTL {args.ttl}s)")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--data", required=True, help="SFT JSONL from build_sft_data")
    p.add_argument("--out", default="checkpoints/sft")
    p.add_argument("--name", default="sft-v1")
    p.add_argument("--rank", type=int, default=32)
    p.add_argument("--lr", type=float, default=1e-4)
    p.add_argument("--epochs", type=int, default=3)
    p.add_argument("--batch-size", type=int, default=8)
    p.add_argument("--max-length", type=int, default=8192)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--ttl", type=int, default=604800, help="checkpoint TTL in seconds")
    p.add_argument("--resume-from", default=None, help="checkpoint state path to resume from")
    p.add_argument("--start-epoch", type=int, default=0, help="starting epoch index")
    p.add_argument("--start-step", type=int, default=0, help="step within start-epoch to resume from")
    p.add_argument("--save-every", type=int, default=0, help="save resumable state every N steps (0 = epoch end only)")
    p.add_argument("--max-minutes", type=float, default=95.0, help="stop and checkpoint after N minutes")
    p.add_argument("--dry-run", action="store_true", help="build Datums only without Tinker calls")
    train(p.parse_args())


if __name__ == "__main__":
    main()
