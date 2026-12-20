# Setup

## 1. Prerequisites

Install Python dependency manager [`uv`](https://docs.astral.sh/uv/) and Docker.

**Linux (Debian/Ubuntu):**

```bash
echo 'deb http://download.opensuse.org/repositories/security:/zeek/Debian_12/ /' | sudo tee /etc/apt/sources.list.d/zeek.list
sudo apt-get update && sudo apt-get install -y docker.io zeek suricata tcpreplay
```

**macOS (via Linux VM for packet capture):**

```bash
brew install colima docker uv
colima start --cpu 4 --memory 8
```

Inside the Colima VM (or a Debian container), install the sensor tools:

```bash
echo 'deb http://download.opensuse.org/repositories/security:/zeek/Debian_12/ /' | sudo tee /etc/apt/sources.list.d/zeek.list
sudo apt-get update && sudo apt-get install -y zeek suricata tcpreplay
```

## 2. Python Environment

```bash
uv sync
```

For Stage-2 fine-tuning or hosted inference on Tinker, install the LLM extras and authenticate:

```bash
uv sync --extra llm
uv run tinker auth login
uv run hf auth login
```

## 3. Lab Capture and Window Generation

```bash
cd lab && RUN_ID=run_01 DURATION_S=600 docker compose up --build -d
docker compose logs -f implant
# Outputs: data/pcaps/run_01.pcap, data/runlogs/run_01.jsonl

cd .. && uv run python -m pipeline.build_windows \
    --pcap data/pcaps/run_01.pcap --runlog data/runlogs/run_01.jsonl \
    --internal-net 172.30.0.0/24 --out data/windows.jsonl
```

If the `capture` container exits immediately, the bridge name differs from `agentic_br0`. Run `ip link` on the Docker host to find the `br-*` interface created for `lab_net`, then set `IFACE` in `lab/docker-compose.yml`.

## 4. Tier-0 Suricata (Offline PCAP Enrichment)

Fetch the ET Open ruleset and enrich generated windows from a saved PCAP:

```bash
suricata-update
uv run python -m pipeline.suricata_runner \
    --pcap data/pcaps/run_01.pcap --internal-net 172.30.0.0/24 \
    --windows data/windows.jsonl --enrich-out data/windows_suri.jsonl
```

On macOS hosts running enrichment outside the VM, install Suricata locally first (`brew install suricata`).

`pipeline/suricata_runner.py` parses `eve.json`, filters `SURICATA ...` and decoder noise, extracts MITRE technique IDs from rule metadata, and attaches a `suricata` summary to each 60 s window by `(host, start_ts)`. Synthetic lab captures typically report `alerts: 0` because ET Open rules target known commodity signatures.

For **real** signature detections, run the same ruleset against the CIC-IDS2017 PCAPs (real attack traffic: scans, DoS, brute force, web attacks, botnet). Write a per-window summary per day and fold them into the demo's Tier-0 panel:

```bash
uv run python -m pipeline.suricata_runner --pcap Tuesday.pcap \
    --internal-net 192.168.10.0/24 --summary-out suri_tue.json
# ... repeat per CIC day, then fold the real alerts in (no alert -> left empty):
python3 demo/fold_suricata.py --summary suri_mon.json --summary suri_tue.json ...
```

## 5. Replay Dashboard

Build a dashboard feed from cascade output and launch Streamlit:

```bash
uv run python -m dashboard.build_events \
    --cascade reports/cascade.jsonl \
    --windows data/windows_cic/wednesday.jsonl \
    --out dashboard/demo_events.json

uv run streamlit run dashboard/app.py
```
