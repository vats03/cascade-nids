"""Deterministic schema validation, flow checks, and GRPO reward functions."""
import json

from pydantic import ValidationError

from .schema import Verdict

PARSE_FAIL_REWARD = -3.0


def parse(completion: str) -> Verdict | None:
    try:
        return Verdict.model_validate(json.loads(completion))
    except (json.JSONDecodeError, ValidationError, TypeError, ValueError):
        return None


def evidence_f1(cited: list[int], gold: list[int]) -> float:
    c, g = set(cited), set(gold)
    if not c and not g:
        return 1.0
    if not c or not g:
        return 0.0
    tp = len(c & g)
    if tp == 0:
        return 0.0
    p, r = tp / len(c), tp / len(g)
    return 2 * p * r / (p + r)


def cited_flows_exist(cited: list[int], n_flows: int) -> bool:
    return all(1 <= i <= n_flows for i in cited)


def reward(completion: str, gold_verdict: str, gold_mitre: str | None,
           gold_flows: list[int], n_flows: int) -> float:
    v = parse(completion)
    if v is None:
        return PARSE_FAIL_REWARD
    r = 1.0 if v.verdict == gold_verdict else -1.0
    if v.verdict == "MALICIOUS" and gold_verdict == "BENIGN":
        r -= 1.0
    if not cited_flows_exist(v.evidence_flows, n_flows):
        r -= 1.5
    if gold_verdict == "MALICIOUS":
        r += 0.5 * evidence_f1(v.evidence_flows, gold_flows)
        if v.mitre_technique == gold_mitre:
            r += 0.5
    return r
