"""Stage-2 live evaluation: sample completions from a model (base few-shot/zero-shot or a
fine-tuned LoRA sampler checkpoint), parse them, and score with model.stage2.metrics.
Needs Tinker auth. Lets us compare base vs SFT vs (later) GRPO on the same held-out set.

Grounded in tinker 0.42.0 + tinker-cookbook: renderer.build_generation_prompt builds the
prompt up to the assistant turn; SamplingClient.sample returns token ids; parse_response
turns them back into the assistant message. Temperature defaults to 0.0 for deterministic,
valid JSON (see docs/TRAINING.md).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from model.stage2.metrics import evaluate

TOKENIZER_MODEL = "thinkingmachines/Inkling-2-Mini"
RENDERER_NAME = "tml_v0"
BASE_MODEL = "thinkingmachines/Inkling-2-Mini:peft:65536:free"


def _to_text(c) -> str:
    """parse_response content may be a str or a list of segments (strings or
    {"text"/"content": ...} dicts), depending on thinking mode. Normalize to a string."""
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        parts = []
        for seg in c:
            if isinstance(seg, str):
                parts.append(seg)
            elif isinstance(seg, dict):
                parts.append(seg.get("text") or seg.get("content") or "")
        return "".join(parts)
    return str(c) if c else ""


def _sampled_tokens(resp) -> list[int]:
    """SampleResponse shape is not documented via model_fields; find the token-id list
    defensively and fail loudly (with the real attrs) if the shape differs."""
    for seq_attr in ("sequences", "samples", "sampled_sequences"):
        seqs = getattr(resp, seq_attr, None)
        if seqs:
            s0 = seqs[0]
            for tok_attr in ("tokens", "token_ids", "output_tokens"):
                v = getattr(s0, tok_attr, None)
                if v:
                    return list(v)
    raise RuntimeError(f"cannot locate tokens in SampleResponse; attrs={dir(resp)}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="val.jsonl chat examples with gold assistant")
    ap.add_argument("--base-model", default=None, help="baseline: sample the base model")
    ap.add_argument("--sampler-path", default=None, help="fine-tuned sampler checkpoint path")
    ap.add_argument("--out", default="reports/stage2_eval.json")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--max-tokens", type=int, default=300)
    ap.add_argument("--effort", type=float, default=0.9,
                    help="thinking effort for build_generation_prompt; lower = less "
                         "chain-of-thought (fairer base-model baseline)")
    ap.add_argument("--few-shot", type=int, default=0, help="prepend N balanced example pairs")
    ap.add_argument("--shots-file", default=None, help="jsonl of SFT examples to draw shots from")
    ap.add_argument("--limit", type=int, default=300)
    ap.add_argument("--dump-preds", default=None,
                    help="also write the per-window preds (completion+gold) here, for "
                         "breakdowns such as per-MITRE-technique accuracy")
    a = ap.parse_args()

    import tinker
    from tinker import SamplingParams
    from tinker_cookbook import renderers, tokenizer_utils
    from tinker_cookbook.renderers import Message

    tok = tokenizer_utils.get_tokenizer(TOKENIZER_MODEL)
    r = renderers.get_renderer(RENDERER_NAME, tok)
    svc = tinker.ServiceClient()
    if a.sampler_path:
        sc = svc.create_sampling_client(model_path=a.sampler_path).result()
        tag = f"fine-tuned ({a.sampler_path})"
    else:
        sc = svc.create_sampling_client(base_model=a.base_model or BASE_MODEL).result()
        tag = f"base ({a.base_model or BASE_MODEL})"
    sp = SamplingParams(max_tokens=a.max_tokens, temperature=a.temperature,
                        stop=r.get_stop_sequences())

    # Few-shot shots (fair baseline for the base model): balanced (input -> gold JSON) pairs.
    shots = []
    if a.few_shot > 0 and a.shots_file:
        srows = [json.loads(l) for l in Path(a.shots_file).read_text().splitlines() if l.strip()]
        mal = [s for s in srows if s.get("label") == "MALICIOUS"]
        ben = [s for s in srows if s.get("label") == "BENIGN"]
        inter = []
        for i in range(a.few_shot):
            inter.append((mal if i % 2 == 0 else ben)[i // 2])
        shots = inter
        tag += f" +{len(shots)}-shot"

    exs = [json.loads(l) for l in Path(a.data).read_text().splitlines() if l.strip()][: a.limit]
    preds = []
    for ex in exs:
        gold = json.loads(ex["messages"][-1]["content"])
        conv = [Message(role="system", content=ex["messages"][0]["content"])]
        for s in shots:
            conv.append(Message(role="user", content=s["messages"][1]["content"]))
            conv.append(Message(role="assistant", content=s["messages"][2]["content"]))
        conv.append(Message(role="user", content=ex["messages"][1]["content"]))
        prompt = r.build_generation_prompt(conv, effort=a.effort)
        resp = sc.sample(prompt, num_samples=1, sampling_params=sp).result()
        msg, _ = r.parse_response(_sampled_tokens(resp))
        # parse_response returns a dict {"role","content"}; content may be str or list.
        raw = msg.get("content") if isinstance(msg, dict) else getattr(msg, "content", "")
        completion = _to_text(raw)
        n_flows = ex["messages"][1]["content"].count("FLOW ")
        preds.append({"completion": completion, "gold": gold, "n_flows": n_flows})

    m = evaluate(preds)
    m["model"] = tag
    m["temperature"] = a.temperature
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(m, indent=2))
    if a.dump_preds:
        Path(a.dump_preds).parent.mkdir(parents=True, exist_ok=True)
        Path(a.dump_preds).write_text(json.dumps(preds))
    print(json.dumps(m, indent=2))


if __name__ == "__main__":
    main()
