"""Stage-2 GRPO trainer on Tinker, resuming from an SFT LoRA checkpoint."""

from __future__ import annotations

import argparse
import asyncio
import json
import random
from pathlib import Path

from .build_sft_data import SYSTEM
from .verifiers import parse, reward

RENDERER_NAME = "tml_v0"
TOKENIZER_MODEL = "thinkingmachines/Inkling-2-Mini"
BASE_MODEL = "thinkingmachines/Inkling-2-Mini:peft:65536:free"

# CIC-2017 training days (Wednesday held out for evaluation).
TRAIN_RUNS = {
    "Friday-WorkingHours",
    "Monday-WorkingHours",
    "Thursday-WorkingHours",
    "Tuesday-WorkingHours",
}


def gold_of(w: dict) -> tuple[str, str | None, list[int], int]:
    gv = "MALICIOUS" if w["label"] == "MALICIOUS" else "BENIGN"
    gm = w.get("mitre")
    gf = list(w.get("evidence_flows") or [])
    n = int(w["features"]["flow_count"])
    return gv, gm, gf, n


def load_pool(path: str, runs: set[str]) -> list[dict]:
    rows = [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]
    return [r for r in rows if r.get("run_id") in runs]


def make_batches(
    pool: list[dict],
    groups_per_batch: int,
    malicious_frac: float,
    iters: int,
    seed: int,
) -> list[list[dict]]:
    """Sample training batches with target malicious window oversampling."""
    rng = random.Random(seed)
    mal = [w for w in pool if w["label"] == "MALICIOUS"]
    ben = [w for w in pool if w["label"] != "MALICIOUS"]
    if not mal or not ben:
        raise SystemExit("make_batches needs both MALICIOUS and non-malicious windows in the pool")
    n_mal = min(len(mal), max(1, round(groups_per_batch * malicious_frac)))
    n_ben = max(0, groups_per_batch - n_mal)
    batches = []
    for _ in range(iters):
        pick = (
            rng.sample(mal, n_mal) if len(mal) >= n_mal else [rng.choice(mal) for _ in range(n_mal)]
        ) + (
            rng.sample(ben, n_ben) if len(ben) >= n_ben else [rng.choice(ben) for _ in range(n_ben)]
        )
        rng.shuffle(pick)
        batches.append(pick)
    return batches


def _build_env_cls():
    """Lazily define IDSTriageEnv so CLI parsing avoids importing tinker_cookbook."""
    import tinker
    from tinker_cookbook import renderers
    from tinker_cookbook.rl.problem_env import ProblemEnv
    from tinker_cookbook.rl.types import StepResult

    class IDSTriageEnv(ProblemEnv):
        """Single-turn triage environment scored via verifiers.reward."""

        def __init__(self, renderer, serialized_text, gold):
            super().__init__(
                renderer,
                convo_prefix=[{"role": "system", "content": SYSTEM}],
                format_coef=0.0,
            )
            self._q = serialized_text
            self._gv, self._gm, self._gf, self._n = gold

        def get_question(self) -> str:
            return self._q

        def check_format(self, s: str) -> bool:
            return parse(s) is not None

        def check_answer(self, s: str) -> bool:
            v = parse(s)
            return bool(v and v.verdict == self._gv)

        def get_reference_answer(self) -> str:
            return f"{self._gv} {self._gm or ''}".strip()

        async def step(self, action, *, extra=None) -> StepResult:
            message, _termination = self.renderer.parse_response(action)
            content = renderers.get_text_content(message)
            r = reward(content, self._gv, self._gm, self._gf, self._n)
            v = parse(content)
            return StepResult(
                reward=r,
                episode_done=True,
                next_observation=tinker.ModelInput.empty(),
                next_stop_condition=self.stop_condition,
                metrics={
                    "reward": r,
                    "parsed": float(v is not None),
                    "verdict_correct": float(bool(v and v.verdict == self._gv)),
                },
            )

    return IDSTriageEnv


def dry_run(args) -> None:
    pool = load_pool(args.windows, TRAIN_RUNS)
    mal = sum(1 for w in pool if w["label"] == "MALICIOUS")
    print(
        f"pool: {len(pool)} train-split escalated windows ({mal} malicious, "
        f"{len(pool) - mal} benign) from runs {sorted(TRAIN_RUNS)}"
    )
    batches = make_batches(pool, args.groups, args.malicious_frac, args.iters, args.seed)
    print(
        f"planned {len(batches)} iterations x {args.groups} groups x {args.group_size} "
        f"rollouts = {args.iters * args.groups * args.group_size} rollouts total"
    )
    from tinker_cookbook import renderers, tokenizer_utils

    tok = tokenizer_utils.get_tokenizer(TOKENIZER_MODEL)
    renderer = renderers.get_renderer(RENDERER_NAME, tok)
    EnvCls = _build_env_cls()
    w = next((x for x in pool if x["label"] == "MALICIOUS"), pool[0])
    env = EnvCls(renderer, w["serialized_text"], gold_of(w))
    obs, stop = asyncio.run(env.initial_observation())
    print(
        f"env OK: gold={env.get_reference_answer()!r}; prompt tokens="
        f"{len(obs.to_ints()) if hasattr(obs, 'to_ints') else 'n/a'}; stop={stop!r}"
    )
    print("dry-run OK")


async def run(args) -> None:
    import time
    import tinker
    from tinker_cookbook import renderers, tokenizer_utils
    from tinker_cookbook.rl.data_processing import (
        assemble_training_data,
        compute_advantages,
        remove_constant_reward_groups,
    )
    from tinker_cookbook.rl.problem_env import ProblemGroupBuilder
    from tinker_cookbook.rl.rollouts import do_group_rollout_and_filter_constant_reward
    from tinker_cookbook.rl.train import train_step

    tok = tokenizer_utils.get_tokenizer(TOKENIZER_MODEL)
    renderer = renderers.get_renderer(RENDERER_NAME, tok)
    EnvCls = _build_env_cls()

    pool = load_pool(args.windows, TRAIN_RUNS)
    if not pool:
        raise SystemExit(f"no train-split windows in {args.windows}")
    batches = make_batches(pool, args.groups, args.malicious_frac, args.iters, args.seed)

    def _p(obj) -> str:
        return (
            getattr(obj, "path", None)
            or getattr(obj, "checkpoint_path", None)
            or getattr(obj, "name", None)
            or str(obj)
        )

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    done_file = out / "grpo_done.json"

    start_iter = 0
    resume_from = args.resume_from
    if resume_from is None and done_file.exists():
        rec = json.loads(done_file.read_text())
        if not rec.get("complete"):
            resume_from, start_iter = rec["state_path"], int(rec.get("iters_done", 0))
    if resume_from is None:
        sft = json.loads(Path(args.sft_done).read_text())
        resume_from = sft["state_path"]
    if args.start_iter is not None:
        start_iter = args.start_iter

    sc = tinker.ServiceClient()
    tc = await sc.create_training_client_from_state(resume_from)
    print(f"resumed training client from {resume_from} at iter {start_iter}")

    def _save(iters_done: int, done: bool, with_sampler: bool) -> None:
        state_path = _p(tc.save_state(args.name, ttl_seconds=args.ttl, overwrite=True).result())
        sampler_path = None
        if with_sampler or done:
            sampler_path = _p(
                tc.save_weights_for_sampler(
                    f"{args.name}-it{iters_done}", ttl_seconds=args.ttl
                ).result()
            )
        rec = {
            "name": args.name,
            "iters_done": iters_done,
            "iters_total": args.iters,
            "state_path": state_path,
            "sampler_path": sampler_path,
            "ttl_seconds": args.ttl,
            "complete": done,
        }
        done_file.write_text(json.dumps(rec))
        print(
            f"  checkpoint: state={state_path}"
            + (f" sampler={sampler_path}" if sampler_path else "")
        )

    start = time.monotonic()
    for it in range(start_iter, args.iters):
        sampling_client = await tc.save_weights_and_get_sampling_client(
            name=f"{args.name}-it{it}"
        )
        batch = batches[it]
        builders = [
            ProblemGroupBuilder(
                env_thunk=(lambda w=w: EnvCls(renderer, w["serialized_text"], gold_of(w))),
                num_envs=args.group_size,
                dataset_name="ids-triage",
            )
            for w in batch
        ]
        groups = await asyncio.gather(
            *[
                do_group_rollout_and_filter_constant_reward(
                    sampling_client,
                    b,
                    max_tokens=args.max_tokens,
                    temperature=args.temperature,
                    do_remove_constant_reward_groups=False,
                )
                for b in builders
            ]
        )
        groups = [g for g in groups if g is not None]
        kept = remove_constant_reward_groups(groups)

        all_rewards = [r for g in groups for r in g.get_total_rewards()]
        mean_reward = sum(all_rewards) / len(all_rewards) if all_rewards else 0.0

        if not kept:
            print(
                f"iter {it + 1}/{args.iters}: all {len(groups)} groups constant-reward "
                f"(mean_reward={mean_reward:.3f}); skipping"
            )
        else:
            advantages_P = compute_advantages(kept)
            data_D, _meta = assemble_training_data(kept, advantages_P)
            await train_step(
                data_D,
                tc,
                learning_rate=args.lr,
                num_substeps=1,
                loss_fn="importance_sampling",
            )
            print(
                f"iter {it + 1}/{args.iters}: groups kept {len(kept)}/{len(groups)}, "
                f"datums {len(data_D)}, mean_reward={mean_reward:.3f}"
            )

        _save(
            it + 1,
            done=False,
            with_sampler=(args.save_every and (it + 1) % args.save_every == 0),
        )
        if (time.monotonic() - start) / 60.0 >= args.max_minutes and it + 1 < args.iters:
            print(
                f"time limit {args.max_minutes}m reached after iter {it + 1}; "
                f"checkpoint saved to {done_file}, re-run to resume"
            )
            return

    _save(args.iters, done=True, with_sampler=True)
    print(f"GRPO complete after {args.iters} iters. See {done_file} (TTL {args.ttl}s).")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--windows", default="data/windows_cic_escalated.jsonl", help="escalated windows JSONL")
    p.add_argument("--out", default="checkpoints/grpo")
    p.add_argument("--name", default="grpo-cic-v1")
    p.add_argument("--sft-done", default="checkpoints/sft_cic/sft_done.json", help="SFT completion JSON containing initial state_path")
    p.add_argument("--iters", type=int, default=30, help="number of GRPO iterations")
    p.add_argument("--groups", type=int, default=8, help="windows per iteration")
    p.add_argument("--group-size", type=int, default=8, help="rollouts per window")
    p.add_argument("--malicious-frac", type=float, default=0.5, help="target malicious window fraction per batch")
    p.add_argument("--lr", type=float, default=2e-5)
    p.add_argument("--temperature", type=float, default=0.7)
    p.add_argument("--max-tokens", type=int, default=700)
    p.add_argument("--ttl", type=int, default=604800, help="checkpoint TTL in seconds")
    p.add_argument("--save-every", type=int, default=0, help="save durable sampler checkpoint every N iters (0 = final only)")
    p.add_argument("--max-minutes", type=float, default=95.0, help="stop and checkpoint after N minutes (resumable via grpo_done.json)")
    p.add_argument("--resume-from", default=None, help="tinker state path override")
    p.add_argument("--start-iter", type=int, default=None, help="starting iteration override")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--dry-run", action="store_true", help="validate pool, env, and prompt formatting locally without Tinker calls")
    args = p.parse_args()
    if args.dry_run:
        dry_run(args)
    else:
        asyncio.run(run(args))


if __name__ == "__main__":
    main()
