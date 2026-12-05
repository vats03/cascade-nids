"""Train LightGBM, calibrate on the calib split, pick thresholds on the thresh split.

Calibration uses FrozenEstimator (cv="prefit" was removed in scikit-learn 1.8):
    CalibratedClassifierCV(FrozenEstimator(model), method="isotonic")
"""
import argparse


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True)
    p.parse_args()
    raise NotImplementedError("M3")


if __name__ == "__main__":
    main()
