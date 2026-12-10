"""Benign periodic poller (health-check / telemetry agent). Near-regular HTTPS polls
at a fixed interval with small jitter, so its windows look beacon-like (low iat_cv).
This defeats the shortcut 'periodic HTTPS == malicious': the gate must escalate it and
Stage 2 must clear it. Entirely benign; nothing is written to the run-log."""
import os
import time

from common import net
from roles import behaviors

TARGET_NAME = os.environ.get("TARGET_HOST", "target_env")
TARGET_DNS = os.environ.get("TARGET_DNS", "172.30.0.10")
DURATION = int(os.environ.get("DURATION_S", "600"))
INTERVAL = float(os.environ.get("POLL_INTERVAL_S", "20"))
# A health agent that polls ONE service regularly: benign but beacon-like.
DESTS = [(TARGET_NAME, "8000")]


def main() -> None:
    rng = net.seed_from_env()
    end = time.time() + DURATION
    while time.time() < end:
        behaviors.benign_poll(DESTS, rng)
        if rng.random() < 0.3:
            behaviors.benign_dns(TARGET_DNS, rng)
        net.jittered_sleep(base_s=INTERVAL, jitter_frac=0.1)   # near-regular, beacon-like


if __name__ == "__main__":
    main()
