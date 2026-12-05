"""Benign client. Uses common.net (same stack as the implant). Produces realistic
periodic HTTPS + DNS: health checks, update polls, data pulls, at human-ish intervals.
This is the benign class. It must look busy and periodic, or 'periodic HTTPS' alone
becomes the malicious label. Connects by hostname so TLS SNI appears, like the implant."""
import os
import time

from common import net

TARGET_NAME = os.environ.get("TARGET_HOST", "target_env")
TARGET_DNS = os.environ.get("TARGET_DNS", "172.30.0.10")
DURATION = int(os.environ.get("DURATION_S", "600"))


def main() -> None:
    rng = net.seed_from_env()
    end = time.time() + DURATION
    while time.time() < end:
        choice = rng.random()
        try:
            if choice < 0.5:
                net.http_get(f"https://{TARGET_NAME}:8000/api/health")
            elif choice < 0.8:
                net.http_get(f"https://{TARGET_NAME}:8000/api/data")
            else:
                net.http_get(f"https://{TARGET_NAME}:8000/api/update")
            net.dns_query(f"svc{rng.randint(1, 5)}.corp.internal", TARGET_DNS)
        except Exception:
            pass
        net.jittered_sleep(base_s=rng.choice([5, 10, 15]), jitter_frac=0.5)


if __name__ == "__main__":
    main()
