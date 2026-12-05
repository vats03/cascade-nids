"""Stage 2: build_sft_data (see docs/PROJECT_PLAN.md, M4)."""
import argparse


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True)
    p.add_argument("--mode", default="sft", choices=["fewshot", "sft"])
    p.parse_args()
    raise NotImplementedError("M4")


if __name__ == "__main__":
    main()
