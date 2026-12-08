"""GRPO trainer helpers: gold extraction, run-split pool, malicious-oversampled batches,
and the reward wiring the env depends on. The env class itself needs the cookbook ML
stack, so that check is import-skipped where it is absent."""
import json

import pytest

from model.stage2 import verifiers
from model.stage2.schema import Verdict
from model.stage2.train_grpo import TRAIN_RUNS, gold_of, load_pool, make_batches


def _window(run_id, label, mitre=None, evidence=None, flow_count=12):
    return {"window_id": "w", "run_id": run_id, "host": "h", "start_ts": 0,
            "label": label, "mitre": mitre, "evidence_flows": evidence or [],
            "features": {"flow_count": flow_count, "iat_cv": 0.1,
                         "dns_max_entropy": 3.9, "unique_dst_ips": 3},
            "serialized_text": "[WINDOW START]\nFLOW 01: ...\n[WINDOW END]"}


def test_gold_of_malicious_and_benign():
    assert gold_of(_window("r", "MALICIOUS", "T1071.001", [2, 3], 16)) == (
        "MALICIOUS", "T1071.001", [2, 3], 16)
    assert gold_of(_window("r", "BENIGN")) == ("BENIGN", None, [], 12)


def test_load_pool_filters_to_train_runs(tmp_path):
    f = tmp_path / "w.jsonl"
    run_in = sorted(TRAIN_RUNS)[0]
    f.write_text("\n".join(json.dumps(w) for w in [
        _window(run_in, "BENIGN"),
        _window(run_in, "MALICIOUS", "T1041", [1]),
        _window("Wednesday-workingHours", "MALICIOUS", "T1041", [1]),  # held-out day
    ]))
    pool = load_pool(str(f), TRAIN_RUNS)
    assert len(pool) == 2 and all(w["run_id"] in TRAIN_RUNS for w in pool)


def test_make_batches_shape_oversampling_and_determinism():
    pool = [_window("r", "MALICIOUS", "T1041", [1]) for _ in range(5)] \
        + [_window("r", "BENIGN") for _ in range(50)]
    batches = make_batches(pool, groups_per_batch=8, malicious_frac=0.5, iters=4, seed=1)
    assert len(batches) == 4 and all(len(b) == 8 for b in batches)
    # ~half malicious per batch despite malicious being rare in the pool
    assert all(sum(w["label"] == "MALICIOUS" for w in b) == 4 for b in batches)
    # deterministic for a fixed seed
    again = make_batches(pool, 8, 0.5, 4, seed=1)
    assert [[w["window_id"] for w in b] for b in batches] == \
           [[w["window_id"] for w in b] for b in again]


def test_reward_wiring_matches_env_contract():
    """The env scores with verifiers.reward; confirm the signal it relies on."""
    gold = Verdict(verdict="MALICIOUS", severity="HIGH", attack_tier="MULTI_STAGE_C2",
                   mitre_technique="T1071.001", evidence_flows=[2, 3],
                   reasoning="r").model_dump_json()
    perfect = verifiers.reward(gold, "MALICIOUS", "T1071.001", [2, 3], n_flows=16)
    wrong_verdict = verifiers.reward(
        Verdict(verdict="BENIGN", severity="LOW", attack_tier="NONE",
                evidence_flows=[], reasoning="r").model_dump_json(),
        "MALICIOUS", "T1071.001", [2, 3], n_flows=16)
    assert perfect > wrong_verdict
    assert verifiers.reward("not json", "MALICIOUS", "T1071.001", [2, 3], 16) == \
        verifiers.PARSE_FAIL_REWARD
    # a false positive (MALICIOUS on a benign window) is penalised below a correct BENIGN
    fp = verifiers.reward(
        Verdict(verdict="MALICIOUS", severity="HIGH", attack_tier="COMMODITY",
                evidence_flows=[1], reasoning="r").model_dump_json(),
        "BENIGN", None, [], n_flows=10)
    tn = verifiers.reward(
        Verdict(verdict="BENIGN", severity="LOW", attack_tier="NONE",
                evidence_flows=[], reasoning="r").model_dump_json(),
        "BENIGN", None, [], n_flows=10)
    assert fp < tn


def test_env_builds_and_scores_if_cookbook_present():
    pytest.importorskip("tinker_cookbook")
    import asyncio

    from tinker_cookbook import renderers, tokenizer_utils

    from model.stage2.train_grpo import RENDERER_NAME, TOKENIZER_MODEL, _build_env_cls
    tok = tokenizer_utils.get_tokenizer(TOKENIZER_MODEL)
    renderer = renderers.get_renderer(RENDERER_NAME, tok)
    EnvCls = _build_env_cls()
    w = _window("r", "MALICIOUS", "T1071.001", [2, 3], 16)
    env = EnvCls(renderer, w["serialized_text"], gold_of(w))
    obs, stop = asyncio.run(env.initial_observation())
    assert stop and obs is not None
    assert env.get_reference_answer() == "MALICIOUS T1071.001"
    assert env.check_format('{"verdict":"MALICIOUS","severity":"HIGH",'
                            '"attack_tier":"MULTI_STAGE_C2","mitre_technique":"T1071.001",'
                            '"evidence_flows":[2,3],"reasoning":"r"}') is True
    assert env.check_format("nope") is False
