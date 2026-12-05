"""Stage1Model: LightGBM plus a prefit isotonic calibrator.

Defined in its own imported module (not in a script run as __main__) so it pickles under a
stable path (model.stage1.calibrated.Stage1Model) and unpickles from any entrypoint
(train, escalate, the dashboard). Replaces CalibratedClassifierCV, which cross-validates
even with FrozenEstimator and breaks on small calibration splits. Isotonic is monotonic,
so ranking (PR-AUC/ROC) is preserved; only probability values are calibrated.
"""
from __future__ import annotations

import numpy as np


class Stage1Model:
    def __init__(self, model, iso):
        self.model = model
        self.iso = iso

    def raw(self, X):
        return self.model.predict_proba(X)[:, 1]

    def predict_proba(self, X):
        p = np.clip(self.iso.predict(self.raw(X)), 0.0, 1.0)
        return np.column_stack([1.0 - p, p])
