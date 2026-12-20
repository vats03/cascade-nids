"""LightGBM classifier wrapped with a prefit isotonic calibrator.

Kept in an importable module so instances pickle under
`model.stage1.calibrated.Stage1Model` across entrypoints.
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
