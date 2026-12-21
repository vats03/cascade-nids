.PHONY: lab lab-down windows stage1 stage2-baseline sft evasion ablation latency demo test

lab:
	docker compose -f lab/docker-compose.yml up --build -d

lab-down:
	docker compose -f lab/docker-compose.yml down

RUN_ID ?= run_01
windows:
	uv run python -m pipeline.build_windows --pcap data/pcaps/$(RUN_ID).pcap --runlog data/runlogs/$(RUN_ID).jsonl --internal-net 172.30.0.0/24 --out data/windows.jsonl

stage1:
	uv run python -m model.stage1.train --config configs/default.json

DATA ?= data/sft/val.jsonl
SHOTS ?= data/sft/train.jsonl
stage2-baseline:
	uv run python -m model.stage2.evaluate_live --data $(DATA) --few-shot 4 --shots-file $(SHOTS)

SFT_DATA ?= data/sft/train.jsonl
sft:
	uv run python -m model.stage2.train_sft --data $(SFT_DATA) --out checkpoints/sft

evasion:
	uv run python -m scripts.evasion_audit

ablation:
	uv run python -m scripts.ablation_llm_vs_tree

latency:
	uv run python -m scripts.benchmark_latency

demo:
	uv run streamlit run demo/streamlit_app.py

test:
	uv run pytest
