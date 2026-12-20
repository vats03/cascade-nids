"""Benign periodic poller (health-check agent).
Regular HTTPS polls with small jitter produce beacon-like windows (low iat_cv)
so the gate must escalate and Stage 2 must clear it.
"""
import os
import time

from common import net
from roles import behaviors

TARGET_NAME = os.environ.get("TARGET_HOST", "target_env")
TARGET_DNS = os.environ.get("TARGET_DNS", "172.30.0.10")
DURATION = int(os.environ.get("DURATION_S", "600"))
INTERVAL = float(os.environ.get("POLL_INTERVAL_S", "20"))
DESTS = [(TARGET_NAME, "8000")]


def main() -> None:
    rng = net.seed_from_env()
    end = time.time() + DURATION
    while time.time() < end:
        behaviors.benign_poll(DESTS, rng)
        if rng.random() < 0.3:
            behaviors.benign_dns(TARGET_DNS, rng)
        net.jittered_sleep(base_s=INTERVAL, jitter_frac=0.1)


if __name__ == "__main__":
    main()
