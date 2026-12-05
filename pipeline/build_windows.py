"""PCAP -> Zeek -> labelled, sanitized 60 s tumbling windows (data/windows.jsonl)."""
import argparse


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True)
    p.parse_args()
    raise NotImplementedError("M1/M2: wire zeek_runner, labels, sanitize, features")


if __name__ == "__main__":
    main()
