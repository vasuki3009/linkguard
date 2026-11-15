"""Final model v2 = setup E from train_controls.py (benign paths matched to the phishing path
distribution), domain-grouped split, isotonic-calibrated RandomForest, is_https dropped.

Thresholds are chosen ONLY on dev-set out-of-fold scores; the hold-out is used for reporting.
Tiers: Dangerous >= t(1% FPR); Suspicious >= t(5% FPR) and < t(1% FPR); Safe < t(5% FPR).

Run:  python train_v2.py
"""
import argparse
import json
import random
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold

from features import FEATURE_NAMES
from train import SEED, fit_calibrated, make_models, metrics_for, recall_at_fpr
from train_controls import featurize, path_match_benign

HERE = Path(__file__).resolve().parent
VERSION = "v2"  # overridden by --version
OUT = HERE / "models" / VERSION
DROP = ["is_https"]
FEATURES = [f for f in FEATURE_NAMES if f not in DROP]


def at_threshold(y, scores, thr):
    pred = scores >= thr
    tp, fp = int((pred & (y == 1)).sum()), int((pred & (y == 0)).sum())
    fn, tn = int((~pred & (y == 1)).sum()), int((~pred & (y == 0)).sum())
    return {"threshold": float(thr), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "recall": tp / max(tp + fn, 1), "fpr": fp / max(fp + tn, 1)}


def main():
    global VERSION, OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="v2")
    args = ap.parse_args()
    VERSION = args.version
    OUT = HERE / "models" / VERSION
    df = pd.read_csv(HERE / "data" / "urls.csv")
    y = df.label.to_numpy()
    groups = df.registered_domain.to_numpy()

    urls = path_match_benign(df, random.Random(SEED))  # same construction as experiment E
    X = featurize(urls, drop=DROP)
    assert list(X.columns) == FEATURES

    dummy = np.zeros(len(df))
    dev_idx, test_idx = next(GroupShuffleSplit(1, test_size=0.2, random_state=SEED).split(dummy, y, groups))
    assert not set(groups[dev_idx]) & set(groups[test_idx]), "domain leakage dev/test"
    Xd, yd, gd = X.iloc[dev_idx], y[dev_idx], groups[dev_idx]
    Xt, yt = X.iloc[test_idx], y[test_idx]
    folds = list(StratifiedGroupKFold(5, shuffle=True, random_state=SEED).split(Xd, yd, gd))
    rf = make_models()["random_forest"].set_params(n_jobs=-1)

    # ---- thresholds from dev out-of-fold calibrated scores
    oof = np.zeros(len(Xd))
    for i, (tr, va) in enumerate(folds, 1):
        assert not set(gd[tr]) & set(gd[va])
        oof[va] = fit_calibrated(sklearn.base.clone(rf), Xd.iloc[tr], yd[tr], gd[tr]).predict_proba(Xd.iloc[va])[:, 1]
        print(f"  fold {i}/5 done", flush=True)
    rec1, t1 = recall_at_fpr(yd, oof, 0.01)
    rec5, t5 = recall_at_fpr(yd, oof, 0.05)
    assert t5 <= t1

    # ---- final model on all of dev, evaluated once on the hold-out
    final = fit_calibrated(sklearn.base.clone(rf), Xd, yd, gd)
    ps = final.predict_proba(Xt)[:, 1]
    hold = metrics_for(yt, ps)
    hold["recall_at_5pct_fpr"] = recall_at_fpr(yt, ps, 0.05)[0]
    at1, at5 = at_threshold(yt, ps, t1), at_threshold(yt, ps, t5)

    tier = np.where(ps >= t1, "DANGEROUS", np.where(ps >= t5, "SUSPICIOUS", "SAFE"))
    tiers = {t: {"phishing": int(((tier == t) & (yt == 1)).sum()), "benign": int(((tier == t) & (yt == 0)).sum())}
             for t in ("DANGEROUS", "SUSPICIOUS", "SAFE")}

    # expected precision of the Dangerous tier at low prevalence (assumes hold-out TPR/FPR carry over)
    prec = {}
    for pi in (0.01, 0.001):
        tpr, fpr = at1["recall"], at1["fpr"]
        prec[str(pi)] = tpr * pi / (tpr * pi + fpr * (1 - pi)) if (tpr * pi + fpr * (1 - pi)) else None

    baseline = {c: float(Xd.loc[yd == 0, c].median()) for c in FEATURES}
    OUT.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": final, "features": FEATURES, "version": VERSION,
                 "thresholds": {"dangerous": float(t1), "suspicious": float(t5)},
                 "baseline": baseline}, OUT / "model.joblib")

    metrics = {
        "version": VERSION,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "setup": "experiment E (path-matched benign), is_https dropped, isotonic-calibrated RandomForest(300), "
                 "all URLs canonicalized with features.canonicalize_url",
        "features": FEATURES,
        "data": {"total_rows": len(df), "phishing": int(y.sum()), "benign": int((y == 0).sum()),
                 "registered_domains": int(len(set(groups))),
                 "rows_per_source": df.source.value_counts().to_dict(),
                 "dev_rows": len(Xd), "dev_phishing": int(yd.sum()),
                 "test_rows": len(Xt), "test_phishing": int(yt.sum())},
        "split_method": ("GroupShuffleSplit 80/20 by registered_domain (private suffixes on) for the hold-out "
                         f"(seed {SEED}); StratifiedGroupKFold(5) by registered_domain on dev for out-of-fold "
                         "scores; isotonic calibration folds also domain-grouped. No domain is in two splits."),
        "tiers": "DANGEROUS >= thresholds.dangerous; SUSPICIOUS >= thresholds.suspicious and < dangerous; else SAFE",
        "thresholds": {"dangerous_at_1pct_fpr": float(t1), "suspicious_at_5pct_fpr": float(t5),
                       "chosen_on": "dev out-of-fold calibrated scores (hold-out not used)"},
        "dev_oof": {**metrics_for(yd, oof), "recall_at_5pct_fpr": rec5},
        "holdout": {**hold, "at_dev_threshold_1pct": at1, "at_dev_threshold_5pct": at5,
                    "tier_counts": tiers,
                    "expected_dangerous_tier_precision_if_prevalence": prec},
        "libs": {"sklearn": sklearn.__version__, "numpy": np.__version__, "pandas": pd.__version__},
        "caveats": [
            "Benign URL paths are SYNTHETIC: they copy the (character-scrambled) path/query shape of randomly "
            "sampled phishing URLs, so path features are deliberately uninformative here. Real benign paths "
            "differ in ways this data does not capture, and the path pool includes hold-out phishing URLs' shapes.",
            f"Prevalence in training/evaluation is {y.mean():.1%} phishing; real traffic is far lower. PR-AUC and "
            "precision are therefore optimistic; the expected-precision figures assume hold-out TPR/FPR carry over.",
            "Benign set is Umbrella/Tranco hostnames (incl. non-web infrastructure names); phishing is "
            "machine-collected (OpenPhish + Phishing.Database, max 20 URLs/domain, hosting platforms <=5%). "
            "Label noise is unmeasured. URLhaus was unavailable (HTTP 410).",
            "url_length still counts the scheme prefix, so scheme leaks by one character even though is_https is dropped.",
            "Single seed and single hold-out split; no confidence intervals computed.",
        ],
    }
    (OUT / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    print(f"\nthresholds (dev OOF): dangerous(1% FPR)={t1:.4f} suspicious(5% FPR)={t5:.4f}")
    print(f"hold-out: PR-AUC={hold['pr_auc']:.4f} ROC-AUC={hold['roc_auc']:.4f} "
          f"recall@1%FPR={hold['recall_at_1pct_fpr']:.4f} recall@5%FPR={hold['recall_at_5pct_fpr']:.4f}")
    print(f"at dev thresholds on hold-out: 1% -> recall {at1['recall']:.4f} fpr {at1['fpr']:.4f} | "
          f"5% -> recall {at5['recall']:.4f} fpr {at5['fpr']:.4f}")
    print("tier counts:", tiers)
    print("expected Dangerous-tier precision at prevalence:", prec)
    print(f"saved {OUT / 'model.joblib'} and metrics.json")


if __name__ == "__main__":
    main()
