.PHONY: lab lab-down windows stage1 stage2-baseline sft eval demo test

lab:
	docker compose -f lab/docker-compose.yml up --build -d

lab-down:
	docker compose -f lab/docker-compose.yml down

RUN_ID ?= run_01
windows:
	uv run python -m pipeline.build_windows --pcap data/pcaps/$(RUN_ID).pcap --runlog data/runlogs/$(RUN_ID).jsonl --internal-net 172.30.0.0/24 --out data/windows.jsonl

stage1:
	uv run python -m model.stage1.train --config configs/default.json

stage2-baseline:
	uv run python -m model.stage2.infer --mode fewshot --config configs/default.json

sft:
	uv run python -m model.stage2.train_sft --config configs/default.json

eval:
	uv run python -m scripts.evaluate --config configs/default.json

demo:
	uv run uvicorn dashboard.api:app --port 8000 & uv run streamlit run dashboard/app.py

test:
	uv run pytest
