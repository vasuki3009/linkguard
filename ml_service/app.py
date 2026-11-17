"""LinkGuard scoring service (FastAPI).

Run:  uvicorn app:app --port 8001      (from ml_service/, see run_ml_service.bat)

Uses the SAME feature module as training (training/features.py). Any failure returns HTTP 503
with a JSON error; the service never answers with a fake SAFE.
"""
import logging
import os
import sys
from functools import lru_cache
from pathlib import Path

import joblib
import pandas as pd
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "training"))
from features import extract_features  # noqa: E402  (same module used in training)

logger = logging.getLogger("linkguard.ml")
MODEL_DIR = Path(os.environ.get("LINKGUARD_MODEL_DIR", ROOT / "training" / "models" / "v2_1"))
MAX_URL_LEN = 2048
# These features still feed the model, but are never shown as a "reason": on their own they are
# artifacts of how URLs are written (trailing slash, path length), not evidence of phishing.
HIDDEN_REASON_FEATURES = {"subdomain_count", "path_length", "url_length"}

app = FastAPI(title="LinkGuard ML service")


class ScoreRequest(BaseModel):
    url: str = Field(min_length=1, max_length=MAX_URL_LEN)

    @field_validator("url")
    @classmethod
    def not_blank(cls, v):
        if not v.strip():
            raise ValueError("url must not be blank")
        return v


class ModelUnavailable(Exception):
    pass


@lru_cache(maxsize=1)
def _load(path):
    bundle = joblib.load(path)
    model = bundle.get("model")
    if model is not None and hasattr(model, "n_jobs"):
        model.n_jobs = 1
    return bundle


def get_bundle():
    path = MODEL_DIR / "model.joblib"
    try:
        return _load(str(path))
    except Exception as e:  # noqa: BLE001 - missing/corrupt/incompatible model
        logger.error("model load failed from %s: %s", path, e)
        raise ModelUnavailable(f"model could not be loaded: {type(e).__name__}") from e


CONTINUOUS = {
    "url_length": "URL length", "host_length": "host name length", "path_length": "path length",
    "query_length": "query string length", "path_depth": "number of path segments",
    "num_dots": "number of dots", "host_hyphens": "number of hyphens in the host",
    "host_digits": "number of digits in the host", "host_digit_ratio": "share of digits in the host",
    "special_chars": "number of special characters", "subdomain_count": "number of subdomain levels",
    "host_entropy": "randomness of the host name",
}
FLAGS = {
    "is_ip_host": "the host is a raw IP address instead of a domain name",
    "has_at_symbol": "the URL contains an '@' symbol",
    "has_userinfo": "the URL has a user@host section that can hide the real host",
    "has_port": "the URL uses an explicit port number",
    "has_punycode": "the host uses punycode (possible look-alike characters)",
    "tld_risk": "the domain ends in a top-level domain often abused for phishing",
    "brand_in_subdomain_mismatch": "a well-known brand name appears in the host but the site is not that brand's domain",
    "brand_in_registered_mismatch": "a well-known brand name is part of the domain name but it is not the brand's domain",
}


def _num(x):
    return int(x) if float(x).is_integer() else round(float(x), 2)


def _describe(name, v, base):
    """Plain-language reason: this feature's value pushed the score towards phishing.

    Direction comes from comparing with the typical (median) legitimate value, because in the
    path-matched training data a feature being LOWER than typical can also look suspicious.
    """
    if name in FLAGS:
        return FLAGS[name] if v else f"the URL does not have a feature typical of legitimate sites ({name})"
    if name == "suspicious_keyword_count":
        return "the URL contains words like login, secure, verify, account, update or bank"
    if name in CONTINUOUS:
        way = "higher" if v > base else "lower"
        return f"the {CONTINUOUS[name]} ({_num(v)}) is {way} than typical for legitimate sites ({_num(base)})"
    return f"{name} = {_num(v)} (typical legitimate value {_num(base)})"


def score_url(url):
    bundle = get_bundle()
    feats = extract_features(url)
    cols = bundle["features"]
    row = pd.DataFrame([[feats[c] for c in cols]], columns=cols)
    # one batch: row 0 = the URL, row i = the URL with feature i replaced by the benign median
    ablated = pd.concat([row] * (len(cols) + 1), ignore_index=True)
    for i, c in enumerate(cols, start=1):
        ablated.loc[i, c] = bundle["baseline"][c]
    probs = bundle["model"].predict_proba(ablated)[:, 1]
    p = float(probs[0])
    drops = sorted(((probs[0] - probs[i], c) for i, c in enumerate(cols, start=1)), reverse=True)
    reasons = [_describe(c, feats[c], bundle["baseline"][c]) for d, c in drops if d > 0 and c not in HIDDEN_REASON_FEATURES][:3]
    t = bundle["thresholds"]
    tier = "DANGEROUS" if p >= t["dangerous"] else "SUSPICIOUS" if p >= t["suspicious"] else "SAFE"
    return {"score": round(p, 4), "tier": tier, "model_version": bundle["version"], "top_reasons": reasons}


def _unavailable(error, detail):
    return JSONResponse(status_code=503, content={"error": error, "detail": detail})


@app.post("/v1/score")
def score(req: ScoreRequest):
    try:
        return score_url(req.url)
    except ModelUnavailable as e:
        return _unavailable("model_unavailable", str(e))
    except Exception as e:  # noqa: BLE001
        logger.exception("scoring failed")
        return _unavailable("scoring_failed", type(e).__name__)


@app.get("/health")
def health():
    try:
        return {"status": "ok", "model_version": get_bundle()["version"]}
    except ModelUnavailable as e:
        return _unavailable("model_unavailable", str(e))
