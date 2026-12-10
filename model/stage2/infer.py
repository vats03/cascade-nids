"""Stage 2 inference: turn a window's serialized flow-metadata text into a verdict JSON
with a fine-tuned LoRA sampler (or the base model).

Header/metadata only: the model reads the Zeek-derived flow summary (protocols, ports, byte
and packet counts, connection states, durations, and sanitized SNI/DNS descriptors), never
packet payload. This is how it would run on real, mostly-encrypted traffic, where payload is
unavailable or confidential; detection rests on observable flow headers, not contents.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from model.stage2.build_sft_data import SYSTEM
from model.stage2.evaluate_live import BASE_MODEL, RENDERER_NAME, TOKENIZER_MODEL, _sampled_tokens, _to_text
from model.stage2.verifiers import parse


def load_sampler(sampler_path: str | None = None, base_model: str | None = None):
    """Create a Tinker sampling client from a fine-tuned checkpoint or a base model."""
    import tinker
    svc = tinker.ServiceClient()
    if sampler_path:
        return svc.create_sampling_client(model_path=sampler_path).result()
    return svc.create_sampling_client(base_model=base_model or BASE_MODEL).result()


def infer_texts(serialized_texts: list[str], sampler, temperature: float = 0.0,
                max_tokens: int = 700, effort: float = 0.9) -> list[dict]:
    """Classify each serialized window. Returns one dict per input:
    {completion, verdict} where verdict is the parsed schema dict or None (parse failure)."""
    from tinker import SamplingParams
    from tinker_cookbook import renderers, tokenizer_utils
    from tinker_cookbook.renderers import Message

    tok = tokenizer_utils.get_tokenizer(TOKENIZER_MODEL)
    r = renderers.get_renderer(RENDERER_NAME, tok)
    sp = SamplingParams(max_tokens=max_tokens, temperature=temperature,
                        stop=r.get_stop_sequences())
    out = []
    for text in serialized_texts:
        conv = [Message(role="system", content=SYSTEM), Message(role="user", content=text)]
        prompt = r.build_generation_prompt(conv, effort=effort)
        resp = sampler.sample(prompt, num_samples=1, sampling_params=sp).result()
        msg, _ = r.parse_response(_sampled_tokens(resp))
        raw = msg.get("content") if isinstance(msg, dict) else getattr(msg, "content", "")
        completion = _to_text(raw)
        v = parse(completion)
        out.append({"completion": completion, "verdict": v.model_dump() if v else None})
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--windows", required=True, help="windows jsonl (needs serialized_text)")
    p.add_argument("--sampler-path", default=None, help="fine-tuned sampler checkpoint")
    p.add_argument("--base-model", default=None, help="instead: sample the base model")
    p.add_argument("--out", default="reports/stage2_infer.jsonl")
    p.add_argument("--temperature", type=float, default=0.0)
    p.add_argument("--max-tokens", type=int, default=700)
    p.add_argument("--limit", type=int, default=None)
    a = p.parse_args()

    rows = [json.loads(l) for l in Path(a.windows).read_text().splitlines() if l.strip()]
    if a.limit:
        rows = rows[: a.limit]
    sampler = load_sampler(a.sampler_path, a.base_model)
    results = infer_texts([r["serialized_text"] for r in rows], sampler,
                          temperature=a.temperature, max_tokens=a.max_tokens)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as fh:
        for r, res in zip(rows, results):
            fh.write(json.dumps({"window_id": r.get("window_id"), "host": r.get("host"),
                                 "start_ts": r.get("start_ts"), **res}) + "\n")
    n_mal = sum(1 for res in results if res["verdict"] and res["verdict"]["verdict"] == "MALICIOUS")
    print(json.dumps({"inferred": len(results), "malicious": n_mal, "out": a.out}))


if __name__ == "__main__":
    main()
