import pytest
from fastapi.testclient import TestClient

import app as service

client = TestClient(service.app)

MODEL_PRESENT = (service.MODEL_DIR / "model.joblib").exists()
needs_model = pytest.mark.skipif(
    not MODEL_PRESENT,
    reason="model.joblib is a gitignored build artifact (regenerate with training/train_v2.py); "
    "not present in a clean checkout such as CI",
)


def score(url):
    return client.post("/v1/score", json={"url": url})


def check_schema(body):
    assert set(body) == {"score", "tier", "model_version", "top_reasons"}
    assert 0.0 <= body["score"] <= 1.0
    assert body["tier"] in {"SAFE", "SUSPICIOUS", "DANGEROUS"}
    assert body["model_version"] == "v2_1"
    assert isinstance(body["top_reasons"], list) and len(body["top_reasons"]) <= 3


@needs_model
def test_health_reports_model_version():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["model_version"] == "v2_1"


@needs_model
def test_clean_url_is_safe():
    r = score("https://www.wikipedia.org/")
    assert r.status_code == 200
    check_schema(r.json())
    assert r.json()["tier"] == "SAFE"


@needs_model
@pytest.mark.parametrize("url", [
    "http://google.com.evil.tk/login",
    "http://paypa1-secure-login.xyz",
    "http://203.0.113.5/login",
])
def test_phishy_urls_are_not_safe(url):
    r = score(url)
    assert r.status_code == 200
    check_schema(r.json())
    assert r.json()["tier"] != "SAFE"
    assert r.json()["top_reasons"], "a non-safe verdict should come with reasons"


@needs_model
def test_ip_host_reason_mentions_ip():
    assert any("IP address" in t for t in score("http://203.0.113.5/login").json()["top_reasons"])


def test_empty_string_is_422():
    assert score("").status_code == 422


def test_blank_string_is_422():
    assert score("   ").status_code == 422


def test_url_over_2048_chars_is_422():
    assert score("http://a.com/" + "x" * 2100).status_code == 422


def test_missing_model_gives_503_not_safe(monkeypatch, tmp_path):
    monkeypatch.setattr(service, "MODEL_DIR", tmp_path)
    r = score("https://www.wikipedia.org/")
    assert r.status_code == 503
    assert r.json()["error"] == "model_unavailable"
    assert "tier" not in r.json()
    assert client.get("/health").status_code == 503


@needs_model
def test_feature_error_gives_503(monkeypatch):
    def boom(_):
        raise RuntimeError("boom")
    monkeypatch.setattr(service, "extract_features", boom)
    r = score("https://www.wikipedia.org/")
    assert r.status_code == 503 and r.json()["error"] == "scoring_failed"
