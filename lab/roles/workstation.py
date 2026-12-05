"""Benign workstation: bursty human-like HTTPS + DNS across several legitimate
destinations, so multi-destination traffic is normal for benign hosts too."""
import os
import time

from common import net
from roles import behaviors

TARGET_DNS = os.environ.get("TARGET_DNS", "172.30.0.10")
DURATION = int(os.environ.get("DURATION_S", "600"))
DESTS = behaviors.parse_dests(os.environ.get("BENIGN_DESTS", "target_env:8000,ext1:443,ext2:443"))


def main() -> None:
    rng = net.seed_from_env()
    end = time.time() + DURATION
    while time.time() < end:
        behaviors.benign_poll(DESTS, rng)
        if rng.random() < 0.3:
            behaviors.benign_dns(TARGET_DNS, rng)
        net.jittered_sleep(base_s=rng.choice([5, 10, 15]), jitter_frac=0.5)


if __name__ == "__main__":
    main()
