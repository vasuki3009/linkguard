"""Controlled experiments: what does the model actually learn?

Every experiment uses the SAME rows, the SAME domain-grouped hold-out split, the SAME
StratifiedGroupKFold(5) on the dev part, and the SAME model (isotonic-calibrated RandomForest).
Only the representation of the URL changes.  Results go to models/v1_controls/ (v1 is untouched).

Run:  python train_controls.py
"""
import argparse
import json
import random
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
import sklearn
from sklearn.inspection import permutation_importance
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold

from features import FEATURE_NAMES, extract_features
from train import SEED, fit_calibrated, make_models, metrics_for, recall_at_fpr

HERE = Path(__file__).resolve().parent
OUT = HERE / "models" / "v1_controls"
R_KEY = "recall_at_1pct_fpr"
MIN_DOMAINS_PER_SOURCE = 200
N_TREES = 100      # was 300 in train.py; reduced for speed in the controls only
PI_SAMPLE = 3000
PI_REPEATS = 2

_SCHEME = re.compile(r"^https?://", re.I)


# ---------------- URL transforms (one per experiment) ----------------
def strip_scheme(u):
    return _SCHEME.sub("", u)


def host_only(u):
    try:
        return urlsplit(u).hostname or ""
    except ValueError:
        return ""


def scramble(s, rng):
    """Same shape as s (length, '/', '?', '=', digits vs letters) but random characters."""
    out = []
    for c in s:
        if c.isdigit():
            out.append(rng.choice("0123456789"))
        elif c.isalpha():
            out.append(rng.choice("abcdefghijklmnopqrstuvwxyz"))
        else:
            out.append(c)
    return "".join(out)


def path_match_benign(df, rng):
    """Give every benign URL the (scrambled) path+query shape of a randomly sampled phishing URL."""
    pools = []
    for u in df.loc[df.label == 1, "url"]:
        p = urlsplit(u)
        pools.append((p.path, p.query))
    urls = []
    for u, label in zip(df.url, df.label):
        if label == 1:
            urls.append(u)
            continue
        p = urlsplit(u)
        path, query = rng.choice(pools)
        path = scramble(path, rng) or "/"
        new = f"{p.scheme}://{p.netloc}{path}" + (f"?{scramble(query, rng)}" if query else "")
        urls.append(new)
    return urls


def featurize(urls, drop=()):
    X = pd.DataFrame([extract_features(u) for u in urls], columns=FEATURE_NAMES)
    return X.drop(columns=list(drop))


def build_experiments(df):
    urls = df.url.tolist()
    rng = random.Random(SEED)
    exps = {}
    exps["A baseline"] = featurize(urls)
    exps["B no-scheme"] = featurize([strip_scheme(u) for u in urls], drop=["is_https"])
    hosts = [host_only(u) for u in urls]
    exps["C host-only"] = featurize(hosts)  # scheme is gone, so is_https is constant 0
    exps["D host-only+no-scheme"] = featurize(hosts, drop=["is_https"])
    exps["E path-matched benign"] = featurize(path_match_benign(df, rng))
    # extra control (not requested): host-only features but the real scheme flag kept
    Xc = featurize(hosts)
    Xc["is_https"] = [int(u.lower().startswith("https://")) for u in urls]
    exps["C+ host-only, scheme flag kept (extra)"] = Xc
    base = featurize(urls)
    exps["F drop subdomain_count"] = base.drop(columns=["subdomain_count"])
    exps["G drop subdomain_count+is_https+host_length"] = base.drop(
        columns=["subdomain_count", "is_https", "host_length"])
    return exps


# ---------------- evaluation ----------------
def run_experiment(name, X, y, groups, dev_idx, test_idx, folds_local):
    rf = make_models()["random_forest"].set_params(n_estimators=N_TREES, n_jobs=-1)
    Xd, yd, gd = X.iloc[dev_idx], y[dev_idx], groups[dev_idx]
    Xt, yt = X.iloc[test_idx], y[test_idx]

    oof = np.zeros(len(Xd))
    for tr, va in folds_local:
        cal = fit_calibrated(sklearn.base.clone(rf), Xd.iloc[tr], yd[tr], gd[tr])
        oof[va] = cal.predict_proba(Xd.iloc[va])[:, 1]
    final = fit_calibrated(sklearn.base.clone(rf), Xd, yd, gd)
    ps = final.predict_proba(Xt)[:, 1]
    # permutation importance on a fixed 3,000-row random sample of the hold-out (same rows every experiment)
    samp = np.random.RandomState(SEED).choice(len(Xt), size=min(PI_SAMPLE, len(Xt)), replace=False)
    pi = permutation_importance(final, Xt.iloc[samp], yt[samp], scoring="average_precision",
                                n_repeats=PI_REPEATS, random_state=SEED, n_jobs=-1)
    order = np.argsort(-pi.importances_mean)
    top = [(X.columns[i], float(pi.importances_mean[i])) for i in order[:5]]
    return {
        "n_features": X.shape[1],
        "cv_oof": metrics_for(yd, oof),
        "holdout": metrics_for(yt, ps),
        "top5_permutation_importance_holdout_AP_drop": top,
    }


def cross_source(df):
    """Train on one phishing source, test on another. Skip unless both have enough domains."""
    ph = df[df.label == 1].groupby("source").registered_domain.nunique().to_dict()
    need = ("openphish", "urlhaus")
    if any(ph.get(s, 0) < MIN_DOMAINS_PER_SOURCE for s in need):
        return {"status": "SKIPPED",
                "reason": (f"needs >= {MIN_DOMAINS_PER_SOURCE} phishing domains in BOTH openphish and "
                           f"urlhaus; data has phishing domains per source = {ph or 'none'}. "
                           "URLhaus download failed (HTTP 410), see build_dataset.py --urlhaus-file.")}
    raise NotImplementedError("enough data now: implement the cross-source split here")


def main():
    global OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="comma-separated experiment letters, e.g. A,D,E")
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--data", default=str(HERE / "data" / "urls.csv"))
    ap.add_argument("--title", default="LinkGuard controls (rerun on rebuilt data)")
    ap.add_argument("--stats", default=None, help="data_stats.json to embed (default: <out>/data_stats.json)")
    args = ap.parse_args()
    OUT = Path(args.out)
    only = set(args.only.upper().split(",")) if args.only else None
    df = pd.read_csv(args.data)
    y = df.label.to_numpy()
    groups = df.registered_domain.to_numpy()
    print(f"rows={len(df)} phishing={int(y.sum())} ({df[df.label == 1].registered_domain.nunique()} domains)")

    # identical split for every experiment (depends only on groups, so it equals train.py's)
    dummy = np.zeros(len(df))
    dev_idx, test_idx = next(GroupShuffleSplit(1, test_size=0.2, random_state=SEED).split(dummy, y, groups))
    assert not set(groups[dev_idx]) & set(groups[test_idx])
    folds = list(StratifiedGroupKFold(5, shuffle=True, random_state=SEED)
                 .split(dummy[dev_idx], y[dev_idx], groups[dev_idx]))
    print(f"dev={len(dev_idx)} (pos {int(y[dev_idx].sum())})  holdout={len(test_idx)} (pos {int(y[test_idx].sum())})")

    results = {}
    for name, X in build_experiments(df).items():
        if only and name[0] not in only:
            continue
        print(f"running {name} ({X.shape[1]} features) ...", flush=True)
        results[name] = run_experiment(name, X, y, groups, dev_idx, test_idx, folds)
        h = results[name]["holdout"]
        print(f"   holdout PR-AUC={h['pr_auc']:.4f} R@1%FPR={h[R_KEY]:.4f}", flush=True)

    results["cross-source (OpenPhish->URLhaus)"] = cross_source(df)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results.json").write_text(json.dumps(
        {"split": "GroupShuffleSplit 80/20 by registered_domain + StratifiedGroupKFold(5) on dev",
         "model": "isotonic-calibrated RandomForest(300)", "seed": SEED,
         "holdout_phishing": int(y[test_idx].sum()), "results": results}, indent=2), encoding="utf-8")

    base = results["A baseline"]["holdout"]
    lines = ["| experiment | #feat | holdout PR-AUC | holdout recall@1%FPR | dPR-AUC vs A | dRecall vs A "
             "| CV PR-AUC | CV recall@1%FPR | top 3 features (permutation importance) |",
             "|---|---|---|---|---|---|---|---|---|"]
    for name, r in results.items():
        if "holdout" not in r:
            lines.append(f"| {name} | - | SKIPPED | SKIPPED | - | - | - | - | {r['reason']} |")
            continue
        h, c = r["holdout"], r["cv_oof"]
        top3 = ", ".join(f"{f} ({v:.3f})" for f, v in r["top5_permutation_importance_holdout_AP_drop"][:3])
        lines.append(f"| {name} | {r['n_features']} | {h['pr_auc']:.4f} | {h[R_KEY]:.4f} | "
                     f"{h['pr_auc'] - base['pr_auc']:+.4f} | {h[R_KEY] - base[R_KEY]:+.4f} | "
                     f"{c['pr_auc']:.4f} | {c[R_KEY]:.4f} | {top3} |")
    table = "\n".join(lines)
    detail = ["", "## Top 5 permutation importances (hold-out, drop in average precision)"]
    for key in [k for k in ("A baseline", "D host-only+no-scheme", "G drop subdomain_count+is_https+host_length")
                if k in results]:
        detail.append(f"\n**{key}**\n")
        detail += [f"- {f}: {v:.4f}" for f, v in results[key]["top5_permutation_importance_holdout_AP_drop"]]
    stats_md = ""
    stats_file = Path(args.stats) if args.stats else OUT / "data_stats.json"
    if stats_file.exists():
        st = json.loads(stats_file.read_text(encoding="utf-8"))
        stats_md = "\n## Data stats (data/urls.csv)\n\n| | phishing | benign |\n|---|---|---|\n"
        for k, label in (("rows", "rows"), ("unique_registered_domains", "unique registered domains"),
                         ("fraction_with_subdomain", "fraction with subdomain"),
                         ("fraction_https", "fraction https"),
                         ("fraction_with_path_or_query", "fraction with path/query")):
            stats_md += f"| {label} | {st['phishing'][k]} | {st['benign'][k]} |\n"
        for k in ("phishing", "benign"):
            stats_md += (f"\n{k} rows per source: {st[k]['rows_per_source']}\n\n"
                         f"top 10 {k} registered domains: {st[k]['top10_registered_domains']}\n")
        stats_md += (f"\nFailed downloads: {st['failed_downloads']}; "
                     f"registered domains in both classes: {st['registered_domains_in_both_classes']}\n")
    report = (f"# {args.title}\n\n"
              f"Hold-out has {int(y[test_idx].sum())} phishing URLs (dev pools {int(y[dev_idx].sum())}).\n"
              + stats_md + "\n" + table + "\n" + "\n".join(detail) + "\n")
    (OUT / "report.md").write_text(report, encoding="utf-8")
    print("\n" + table + "\n" + "\n".join(detail))


if __name__ == "__main__":
    sys.exit(main())
