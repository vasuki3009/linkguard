import numpy as np
from train import recall_at_fpr


def test_recall_at_fpr_perfect_separation():
    y = np.array([0] * 100 + [1] * 10)
    s = np.array([0.1] * 100 + [0.9] * 10)
    rec, thr = recall_at_fpr(y, s)
    assert rec == 1.0 and 0.1 < thr <= 0.9


def test_recall_at_fpr_respects_fpr_cap():
    y = np.array([0] * 100 + [1] * 10)
    s = np.array([0.5] * 100 + [0.5] * 10)  # no signal
    rec, _ = recall_at_fpr(y, s, 0.01)
    assert rec <= 0.01 + 1e-9
