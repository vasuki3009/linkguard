![CI](https://github.com/vasuki3009/flink-bot/actions/workflows/ci.yml/badge.svg)

# LinkGuard

Phishing URL detection bot for WhatsApp and Telegram.

## Architecture

```mermaid
flowchart LR
    User -->|WhatsApp| Twilio
    User -->|Telegram| TG[Telegram API]
    Twilio -->|POST /api/whatsapp/webhook| WH[Webhook<br/>auth + dedup + rate limit]
    TG -->|POST /api/telegram/webhook| WH
    WH --> GK[MessageGatekeeper<br/>URL validation]
    GK --> SHC[SafeHttpClient<br/>redirect chain + SSRF check]
    SHC --> NLP[NlpService]
    NLP --> BL{Blocklist<br/>check}
    BL -->|hit| V[Verdict: DANGEROUS]
    BL -->|miss| RE[Rule Engine<br/>UrlAnalyzer]
    BL -->|miss| ML[Python ML Service<br/>FastAPI :8001]
    RE --> Merge[max score]
    ML --> Merge
    Merge --> V2[Verdict + Reasons]
    V --> Reply
    V2 --> Reply
    Reply --> User
```

## How it works

When a user sends a URL through WhatsApp or Telegram, the webhook validates the request signature, deduplicates it, and enforces a per-user rate limit. The URL is then followed through its redirect chain (with SSRF protection at each hop) and checked against a live phishing-domain blocklist updated every six hours from OpenPhish and Phishing.Database. If the domain is not blocklisted, the URL is scored by both a Java rule engine (brand impersonation, suspicious TLDs, shorteners) and a Python ML model (calibrated random forest on 22 lexical features), and the higher-risk verdict wins.

## Evaluation

Trained on 8,000 phishing URLs (6,286 domains) and 22,453 benign URLs. Domain-grouped hold-out split, seed 42.

| Experiment | PR-AUC | Recall @ 1% FPR |
|---|---|---|
| A — Baseline (full URL, path-matched benign) | 0.908 | 0.708 |
| E — Path-controlled | 0.694 | 0.297 |
| D — Host-only | 0.590 | 0.163 |

Lexical features alone have limited recall; the system uses threat feeds and rules as primary detection layers.

## Recognition

- 2nd Prize, AIxora'26
- 1st Prize, Mini Project Expo

## Quick start

```bash
cp compose.env.example .env
# Fill in TELEGRAM_BOT_TOKEN, TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN

# Train the ML model (needed once — models are not committed)
cd ml_service/training
python build_dataset.py
python train_v2.py --version v2_1
cd ../..

# Run
docker compose up --build
```

The Java app runs on port 8080, the ML service on 8001. Health checks: `/actuator/health` and `/health`.

## Project structure

```
├── src/main/java/com/fakelinkbot/
│   ├── controller/         WhatsApp, Telegram, Blocklist webhooks
│   ├── service/            NlpService, SafeHttpClient, MessageGatekeeper, PhishingFeedService
│   ├── analyzer/           UrlAnalyzer (rules), RiskScorer
│   └── model/              AnalysisResult
├── ml_service/
│   ├── app.py              FastAPI scoring service (POST /v1/score)
│   ├── training/
│   │   ├── features.py     Shared feature extraction (22 features)
│   │   ├── build_dataset.py  Dataset from OpenPhish, Phishing.Database, Umbrella, Tranco
│   │   ├── train_v2.py     Train the production model
│   │   └── train_controls.py  Controlled experiments (A–G)
│   └── tests/              Sanity regression gate
├── Dockerfile              Multi-stage Java build
├── ml_service/Dockerfile   Python ML service
├── docker-compose.yml      Java app + ML service
└── .github/workflows/ci.yml  Java test, Python test, Docker build
```

## Security

- **SSRF protection**: SafeHttpClient resolves DNS and rejects loopback, site-local, link-local, multicast, wildcard, and carrier-grade NAT addresses before connecting. Decimal IP encoding (e.g. 2130706433) is detected and blocked.
- **Webhook authentication**: Twilio requests are validated with `RequestValidator` (X-Twilio-Signature). Telegram webhooks use a constant-time comparison of the secret token header.
- **No secrets in the repository**: all credentials are read from environment variables. Hard-coded secrets were removed and should be rotated (they exist in early git history before the filter-repo rewrite).
- **Input validation**: URLs over 2,048 characters, non-HTTP schemes, and control characters are rejected. Replies use Twilio's `MessagingResponse` builder to avoid XML injection.
- **Rate limiting**: 10 requests per minute per user, Caffeine-based message deduplication with 10-minute TTL.

## Known limitations

- The ML model uses only lexical URL features — it does not fetch or analyze page content.
- Threat feed updates lag real-time phishing campaigns by hours.
- Benign training URLs use synthetic paths (scrambled from phishing path shapes), so path-based features are weaker than they would be with real benign browsing data.
- No persistent storage yet — blocklist and rate-limit state are in-memory and reset on restart.
- The sanity regression gate is small (66 URLs) and hand-picked.
- URLhaus feed is unavailable (HTTP 410); the dataset uses OpenPhish and Phishing.Database only.

## License

MIT
