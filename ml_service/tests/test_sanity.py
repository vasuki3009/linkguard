"""Regression gate: hand-written real-world URLs with an expected tier bound.

max_tier=SUSPICIOUS  -> the URL must NOT be DANGEROUS (well-known benign sites)
min_tier=SUSPICIOUS  -> the URL must be SUSPICIOUS or DANGEROUS, never SAFE (lookalikes/keyword patterns)
Scores the ML model only (app.score_url), not the Java rule engine.
"""
import csv
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app as service  # noqa: E402

ORDER = {"SAFE": 0, "SUSPICIOUS": 1, "DANGEROUS": 2}
CSV = Path(__file__).resolve().parent / "sanity_urls.csv"

needs_model = pytest.mark.skipif(
    not (service.MODEL_DIR / "model.joblib").exists(),
    reason="model.joblib is a gitignored build artifact (regenerate with training/train_v2.py); "
    "not present in a clean checkout such as CI",
)


def rows():
    with CSV.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def test_sanity_set_has_both_kinds_and_about_sixty_urls():
    r = rows()
    assert 55 <= len(r) <= 70
    assert any(x["max_tier"] for x in r) and any(x["min_tier"] for x in r)


@needs_model
def test_real_world_sanity_urls():
    failures = []
    for row in rows():
        res = service.score_url(row["url"])
        tier = ORDER[res["tier"]]
        if row["max_tier"] and tier > ORDER[row["max_tier"]]:
            failures.append(f"MUST NOT BE {res['tier']}: {row['url']}  (score {res['score']})")
        if row["min_tier"] and tier < ORDER[row["min_tier"]]:
            failures.append(f"MUST BE FLAGGED, got {res['tier']}: {row['url']}  (score {res['score']})")
    for f in failures:
        print(f)
    assert not failures, f"{len(failures)} sanity URL(s) failed:\n" + "\n".join(failures)


@needs_model
def test_reasons_never_use_hidden_features():
    banned = ("URL length", "path length", "number of subdomain levels")
    for row in rows():
        for reason in service.score_url(row["url"])["top_reasons"]:
            assert not any(b in reason for b in banned), (row["url"], reason)
