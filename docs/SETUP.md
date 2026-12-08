# Setup (macOS, Apple Silicon, all free)

## 1. Linux VM (the "sensor")

Colima (Apache-2.0) gives a free Linux VM with Docker. Lima or OrbStack (free for
personal use) also work.

```bash
brew install colima docker
colima start --arch aarch64 --cpu 4 --memory 8 --vm-type vz
```

Inside the VM you will run Suricata, Zeek and tcpreplay. Capture happens on the Docker
bridge interface the lab creates, so no physical NIC is involved.

## 2. Host tools

```bash
brew install uv llama.cpp
uv sync
```

## 3. Sensor tools (inside the VM, or via a Debian container)

```bash
# Zeek
echo 'deb http://download.opensuse.org/repositories/security:/zeek/Debian_12/ /' | sudo tee /etc/apt/sources.list.d/zeek.list
sudo apt-get update && sudo apt-get install -y zeek suricata tcpreplay
```

## 4. Tinker (training only, needs internet)

```bash
uv sync --extra llm
uv run tinker auth login
uv run hf auth login
```

## 5. First run (P1)

```bash
cd lab && RUN_ID=run_01 DURATION_S=600 docker compose up --build -d
docker compose logs -f implant        # watch the state machine
# -> data/pcaps/run_01.pcap, data/runlogs/run_01.jsonl
cd .. && uv run python -m pipeline.build_windows \
    --pcap data/pcaps/run_01.pcap --runlog data/runlogs/run_01.jsonl \
    --internal-net 172.30.0.0/24 --out data/windows.jsonl
```

If the `capture` container exits immediately, the bridge name differs from
`agentic_br0`: run `ip link` in the VM, find the `br-*` interface Docker created for
`lab_net`, and set `IFACE` in `lab/docker-compose.yml`.

## 6. Tier-0 Suricata (offline, on any PCAP)

Signature IDS runs offline on a saved PCAP; no live interface needed. On macOS:

```bash
brew install suricata
suricata-update            # fetch the ET Open ruleset (carries MITRE metadata)
uv run python -m pipeline.suricata_runner \
    --pcap data/pcaps/run_01.pcap --internal-net 172.30.0.0/24 \
    --windows data/windows.jsonl --enrich-out data/windows_suri.jsonl
```

This parses `eve.json`, drops decoder noise, extracts MITRE technique ids from rule
metadata, and attaches a `suricata` summary to each 60 s window by `(host, start_ts)`.
On synthetic lab traffic it reports `alerts: 0` (no ET rule matches novel synthetic C2);
it produces signal on real malware captures. In the Linux VM, `suricata` and
`suricata-update` come from the apt install in step 2.
