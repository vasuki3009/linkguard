"""Honest training: domain-grouped CV + domain-grouped final hold-out + isotonic calibration.

Run:  python train.py            (needs data/urls.csv from build_dataset.py)
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, confusion_matrix,
                             roc_auc_score, roc_curve)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from features import FEATURE_NAMES, extract_features

HERE = Path(__file__).resolve().parent
SEED = 42
TARGET_FPR = 0.01
MIN_POSITIVES, MIN_POSITIVE_DOMAINS = 200, 50


def recall_at_fpr(y_true, scores, max_fpr=TARGET_FPR):
    """(recall, threshold) at the best operating point with FPR <= max_fpr."""
    fpr, tpr, thr = roc_curve(y_true, scores)
    ok = fpr <= max_fpr
    i = np.where(ok)[0][-1]  # roc_curve is sorted by increasing fpr/tpr
    return float(tpr[i]), float(thr[i])


def metrics_for(y_true, scores):
    rec, _ = recall_at_fpr(y_true, scores)
    return {
        "roc_auc": float(roc_auc_score(y_true, scores)),
        "pr_auc": float(average_precision_score(y_true, scores)),
        f"recall_at_{int(TARGET_FPR * 100)}pct_fpr": rec,
    }


def make_models():
    models = {
        "random_forest": RandomForestClassifier(
            n_estimators=300, min_samples_leaf=2, class_weight="balanced_subsample",
            n_jobs=-1, random_state=SEED),
        "logistic_regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(class_weight="balanced", max_iter=2000, random_state=SEED)),
    }
    try:
        from lightgbm import LGBMClassifier
        models["lightgbm"] = LGBMClassifier(
            n_estimators=300, learning_rate=0.05, class_weight="balanced",
            random_state=SEED, verbose=-1)
    except ImportError:
        print("[skip] LightGBM is not installed (pip install lightgbm to include it).")
    return models


def fit_calibrated(base, X, y, groups, n_splits=3):
    """Isotonic calibration whose calibration folds never share a domain with the fit folds."""
    cv = list(StratifiedGroupKFold(n_splits, shuffle=True, random_state=SEED).split(X, y, groups))
    return CalibratedClassifierCV(base, method="isotonic", cv=cv).fit(X, y)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(HERE / "data" / "urls.csv"))
    ap.add_argument("--out", default=str(HERE / "models" / "v1"))
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--force", action="store_true", help="train even if the data is too small")
    args = ap.parse_args()

    df = pd.read_csv(args.data)
    n_pos = int((df.label == 1).sum())
    n_pos_dom = df.loc[df.label == 1, "registered_domain"].nunique()
    print(f"rows={len(df)} phishing={n_pos} ({n_pos_dom} domains) benign={int((df.label == 0).sum())}")
    if (n_pos < MIN_POSITIVES or n_pos_dom < MIN_POSITIVE_DOMAINS) and not args.force:
        sys.exit(f"REFUSING to train: need >= {MIN_POSITIVES} phishing URLs on >= "
                 f"{MIN_POSITIVE_DOMAINS} distinct domains, have {n_pos}/{n_pos_dom}. "
                 "Add more phishing data (see build_dataset.py --urlhaus-file) or pass --force.")

    print("extracting features ...")
    X = pd.DataFrame([extract_features(u) for u in df.url], columns=FEATURE_NAMES)
    y = df.label.to_numpy()
    groups = df.registered_domain.to_numpy()

    # ---- final hold-out, grouped by registered domain (never touched until the end)
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
    dev_idx, test_idx = next(gss.split(X, y, groups))
    Xd, yd, gd = X.iloc[dev_idx], y[dev_idx], groups[dev_idx]
    Xt, yt, gt = X.iloc[test_idx], y[test_idx], groups[test_idx]
    assert not set(gd) & set(gt), "domain leakage between dev and test"
    print(f"dev rows={len(Xd)} (pos {int(yd.sum())}), test rows={len(Xt)} (pos {int(yt.sum())}), "
          f"domains shared dev/test: 0")
    if yt.sum() < 20:
        print(f"WARNING: only {int(yt.sum())} phishing URLs in the hold-out; metrics will be very noisy.")

    # ---- grouped CV on dev (out-of-fold scores) for each model
    folds = list(StratifiedGroupKFold(args.folds, shuffle=True, random_state=SEED).split(Xd, yd, gd))
    results, oof_cal = {}, {}
    models = make_models()
    for name, model in models.items():
        oof = np.zeros(len(Xd))
        for tr, va in folds:
            assert not set(gd[tr]) & set(gd[va])
            oof[va] = sklearn.base.clone(model).fit(Xd.iloc[tr], yd[tr]).predict_proba(Xd.iloc[va])[:, 1]
        results[name] = {"cv_oof": metrics_for(yd, oof)}
        full = sklearn.base.clone(model).fit(Xd, yd)
        results[name]["holdout"] = metrics_for(yt, full.predict_proba(Xt)[:, 1])
        print(f"  {name}: done")

    best = max(results, key=lambda n: results[n]["cv_oof"]["pr_auc"])
    print(f"best model by CV PR-AUC: {best}")

    # ---- honest calibrated OOF scores for the best model -> pick threshold at 1% FPR
    oof = np.zeros(len(Xd))
    for tr, va in folds:
        cal = fit_calibrated(sklearn.base.clone(models[best]), Xd.iloc[tr], yd[tr], gd[tr])
        oof[va] = cal.predict_proba(Xd.iloc[va])[:, 1]
    cv_rec, threshold = recall_at_fpr(yd, oof)
    results[best + "+isotonic"] = {"cv_oof": metrics_for(yd, oof)}

    # ---- final model: calibrate on all of dev, evaluate once on the hold-out
    final = fit_calibrated(sklearn.base.clone(models[best]), Xd, yd, gd)
    ps = final.predict_proba(Xt)[:, 1]
    results[best + "+isotonic"]["holdout"] = metrics_for(yt, ps)
    pred = (ps >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(yt, pred, labels=[0, 1]).ravel()
    cm = {"threshold": threshold, "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
          "holdout_fpr": float(fp / max(fp + tn, 1)), "holdout_recall": float(tp / max(tp + fn, 1))}

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": final, "features": FEATURE_NAMES, "threshold": threshold, "version": "v1"},
                out / "model.joblib")
    pd.DataFrame([[tn, fp], [fn, tp]], index=["actual_benign", "actual_phishing"],
                 columns=["pred_benign", "pred_phishing"]).to_csv(out / "confusion_matrix.csv")

    metrics = {
        "trained_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "features": FEATURE_NAMES,
        "data": {
            "total_rows": len(df), "phishing": n_pos, "benign": int((df.label == 0).sum()),
            "phishing_registered_domains": int(n_pos_dom),
            "rows_per_source": df.source.value_counts().to_dict(),
            "dev_rows": len(Xd), "dev_phishing": int(yd.sum()),
            "test_rows": len(Xt), "test_phishing": int(yt.sum()),
        },
        "split_method": (f"GroupShuffleSplit 80/20 by registered_domain for the final hold-out "
                         f"(seed {SEED}); StratifiedGroupKFold({args.folds}) by registered_domain "
                         "on the dev part for model selection/threshold; isotonic calibration "
                         "folds are also domain-grouped. No domain appears in two splits."),
        "selected_model": best + "+isotonic",
        "threshold": threshold,
        "threshold_rule": f"highest recall with FPR <= {TARGET_FPR:.0%} on calibrated out-of-fold dev scores",
        "confusion_matrix_holdout": cm,
        "results": results,
        "libs": {"sklearn": sklearn.__version__, "numpy": np.__version__, "pandas": pd.__version__},
        "caveats": [
            "Benign URLs are synthetic (https://<tranco-domain>/ + optional path); phishing URLs are real. "
            "Scheme/path style differ between classes, so features like is_https may act as shortcuts.",
            "Phishing registered domains are few relative to URLs (many on shared hosting); "
            "a hold-out grouped by domain therefore contains few distinct phishing domains.",
        ],
    }
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    key = f"recall_at_{int(TARGET_FPR * 100)}pct_fpr"
    print(f"\n{'model':<28}{'split':<9}{'ROC-AUC':>9}{'PR-AUC':>9}{'R@1%FPR':>9}")
    for name, r in results.items():
        for split in ("cv_oof", "holdout"):
            if split in r:
                m = r[split]
                print(f"{name:<28}{split:<9}{m['roc_auc']:>9.4f}{m['pr_auc']:>9.4f}{m[key]:>9.4f}")
    print(f"\nthreshold={threshold:.4f}  hold-out confusion: TN={tn} FP={fp} FN={fn} TP={tp}")
    print(f"saved: {out / 'model.joblib'}, {out / 'metrics.json'}, {out / 'confusion_matrix.csv'}")


if __name__ == "__main__":
    main()
