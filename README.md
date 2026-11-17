# LinkGuard — real-time phishing URL detection on Telegram

LinkGuard scans any URL a user sends and returns a verdict in under 2 seconds, combining a calibrated ML model, a live feed of 300K+ known-phishing domains, and SSRF-safe redirect tracing.

| | |
|---|---|
| **Try it** | **Telegram:** [@LinkGuardChat_bot](https://t.me/LinkGuardChat_bot) — send any link, get a verdict |
| **Live** | [Landing page](https://linkguard-landing.vercel.app) · [Backend API](https://linkguard-backend-2qbc.onrender.com) |
| **Stack** | Spring Boot 3 (Java 21) · FastAPI (Python) · scikit-learn Random Forest · Docker · Twilio |

> Verdicts are automated heuristics and an ML model, not a guarantee. Always exercise judgment with unfamiliar links, especially ones asking for credentials or payment.

![LinkGuard landing page](docs/screenshots/landing-hero.png)

## Contents

[Problem](#problem) · [Origin](#origin) · [Features](#features) · [Example](#example) · [Architecture](#architecture) · [Engineering story](#engineering-story-when-098-accuracy-was-a-lie) · [Tech stack](#tech-stack) · [Getting started](#getting-started) · [Configuration](#configuration) · [Model evaluation](#model-evaluation) · [Security](#security) · [Limitations](#limitations) · [Future work](#future-work) · [Project layout](#project-layout)

## Problem

Phishing links spread fastest where people already talk — WhatsApp forwards, Telegram groups, SMS. Most link-safety tools are browser extensions or web lookups that a victim has to think to use *before* clicking. LinkGuard meets people where the link already is: paste it into a chat the user already has open, and get a plain-language verdict with the actual reasons behind it, not just a safe/unsafe flag.

## Origin

What the project went through, in order:

- **Initial state** — a working Spring Boot skeleton with Twilio WhatsApp and Telegram webhooks, but the ML model was silently inactive (feature mismatch between training and serving caused every request to fail closed to "safe"), the training set was 60 rows, and domain matching used substring comparison (`google.com.evil.tk` matched as trusted).
- **Hardening pass** — secrets moved out of source control and rotated, substring matching replaced with proper eTLD+1 parsing (Guava `InternetDomainName`), and the ML service changed to fail loudly (HTTP 503) instead of silently returning a safe score.
- **The accuracy investigation** — see [Engineering story](#engineering-story-when-098-accuracy-was-a-lie) below. A reported 0.98 accuracy turned out to be measuring dataset artifacts, not phishing detection.
- **Dataset rebuild** — 8,000 phishing URLs across 6,286 distinct domains, domain-grouped K-fold splits, and path-matched benign controls, bringing the honestly-measured PR-AUC to 0.694.
- **Production infrastructure** — SSRF-safe redirect following (DNS resolution + private IP range rejection at every hop), webhook signature/secret-token validation, message deduplication, per-user rate limiting, a live phishing-feed blocklist (OpenPhish + Phishing.Database, 317K+ domains), a Tranco top-10K trusted-domain allowlist, Docker multi-stage builds, and a GitHub Actions CI pipeline.
- **Verdict pipeline debugging** — the Telegram bot's reply header was found to be driven by a different code path (`TelegramBot.java`, a long-polling handler) than the one being edited (`TelegramController.java`, a webhook handler) — both existed in the same codebase, and only one was actually wired to the running bot.

## Features

- **Instant verdicts in chat** — send a link to the bot, get a verdict with specific reasons in the same conversation.
- **Dual-engine scoring** — a deterministic Java rule engine (brand lookalike detection via Levenshtein distance, TLD risk, phishing keyword matching) runs alongside a calibrated Random Forest classifier; the two are reconciled into one score.
- **SSRF-safe redirect tracing** — follows up to 5 redirect hops, resolving DNS and rejecting loopback, site-local, link-local, multicast, wildcard, and carrier-grade NAT (100.64/10) address ranges at every hop.
- **Live threat intelligence** — OpenPhish and Phishing.Database feeds refresh every 6 hours, matched on registrable domain (eTLD+1), with an allowlist for known-good domains that appear in feeds only because of abusive subdomains (e.g. `sites.google.com`).
- **Trusted domain allowlist** — Tranco top-10K legitimate domains short-circuit directly to a safe verdict, cutting both false positives and latency.
- **Two channels** — Telegram bot (long polling) and Twilio WhatsApp/SMS webhook, sharing the same analysis pipeline.

## Example

**Safe link**

```
NO RED FLAGS FOUND
URL: https://www.google.com/
Score: 0/100
Engine: Tranco Allowlist
Safe to open.
```

**Phishing link**

```
DANGEROUS LINK DETECTED
URL: paypa1-secure-login.xyz/verify?id=88
Score: 100/100
Reasons:
  Redirect chain blocked: DNS resolution failed
  Number substitution detected (0 instead of o)
  Brand impersonation detected
  Suspicious TLD: .xyz
  Phishing keyword: verify
  ML: domain ends in a TLD often abused for phishing
Do not click this link!
```

## Architecture

```mermaid
flowchart LR
    userTG["User on Telegram"]
    userWA["User on WhatsApp"]
    twilio["Twilio API"]

    subgraph backend["Spring Boot backend (Java 21)"]
        webhook["Webhook auth<br/>signature / secret-token check"]
        gatekeeper["MessageGatekeeper<br/>dedup, rate limit, validation"]
        nlp["NlpService orchestrator"]
        blocklist["Phishing feed blocklist<br/>eTLD+1 match"]
        allowlist["Tranco allowlist<br/>top-10K trusted"]
        ssrf["SafeHttpClient<br/>SSRF-safe redirect trace"]
        rules["Rule engine<br/>UrlAnalyzer + RiskScorer"]
        webhook --> gatekeeper --> nlp
        nlp --> blocklist
        nlp --> allowlist
        nlp --> ssrf
        nlp --> rules
    end

    ml["FastAPI ML service<br/>Random Forest, calibrated"]
    feeds["OpenPhish /<br/>Phishing.Database"]

    userTG -->|long polling| backend
    userWA --> twilio -->|"POST /api/whatsapp/webhook"| webhook
    rules -->|"POST /v1/score"| ml
    blocklist -.refreshed every 6h.-> feeds
    backend -->|verdict + reasons| userTG
    backend -->|verdict + reasons| twilio
```

**How a message is scored**

```mermaid
sequenceDiagram
    participant U as User
    participant B as Backend
    participant F as Phishing feed
    participant T as Tranco allowlist
    participant S as SafeHttpClient
    participant M as ML service

    U->>B: Sends a URL
    B->>F: Check registered domain
    alt Known phishing domain
        F-->>B: Match
        B-->>U: DANGEROUS (95+)
    else Not listed
        B->>T: Check Tranco top-10K
        alt Trusted domain
            T-->>B: Trusted
            B-->>U: NO RED FLAGS FOUND (short-circuit)
        else Not trusted
            B->>S: Follow redirect chain (SSRF-safe)
            S-->>B: Final URL + chain
            B->>F: Check chain destinations
            B->>M: Score URL (rules + ML)
            M-->>B: Score, tier, reasons
            B-->>U: Verdict + reasons
        end
    end
```

## Engineering story: when 0.98 accuracy was a lie

An early version of the model scored 0.98 accuracy, which should have been a red flag by itself. A controlled experiment told the real story: training a model on **only the presence of a subdomain** (no other signal) got 90% accuracy on phishing URLs and 0% on benign ones — the dataset's phishing URLs had subdomains at a wildly different rate than the benign URLs, for reasons that had nothing to do with phishing. A second experiment found the same problem with path style: URLs with an empty path scored very differently than URLs with a path, again because of how the dataset was assembled rather than any real signal.

The fix was threefold: a `canonicalize_url()` step applied identically in training and serving (so `google.com` and `google.com/` are the same input), domain-grouped K-fold splits (so the same domain never appears in both train and test), and path-matched benign controls (benign URLs sampled to match the phishing set's path-length distribution). The honestly-measured PR-AUC came out to 0.694 — worse-looking than 0.98, but the only number that means anything when the model meets a URL it has never seen. Lesson: an evaluation number that looks too good is a bug report, not a result.

A related bug surfaced later: the Telegram bot's reply header kept showing "SUSPICIOUS LINK" even when the backend logs confirmed the verdict was "No red flags found." The cause wasn't the verdict logic — it was that two separate classes handled Telegram messages (`TelegramController.java`, a webhook handler, and `TelegramBot.java`, a long-polling handler), and only the second one was actually wired up and running. Every fix applied to the first file compiled successfully and had zero effect, because it wasn't the code path serving real traffic.

## Tech stack

| Layer | Technology | Purpose |
|---|---|---|
| Backend | Java 21, Spring Boot 3 | Webhooks, orchestration, REST API |
| ML service | Python, FastAPI | `/v1/score` scoring endpoint |
| Classifier | scikit-learn, Random Forest | Isotonic-calibrated phishing probability |
| Messaging | Telegram Bot API (long polling), Twilio (WhatsApp/SMS) | Inbound/outbound messages |
| Domain parsing | Guava `InternetDomainName` / `tldextract` | eTLD+1 extraction, Java and Python sides |
| Redirect safety | `java.net.http.HttpClient` | SSRF-safe, manual DNS validation per hop |
| Dedup & rate limiting | Caffeine | In-memory cache with TTL |
| Build & run | Maven, Docker, Docker Compose | Local stack and container images |
| CI | GitHub Actions | java-test, python-test, docker-build |
| Testing | JUnit 5, pytest | Unit tests across both services |

## Getting started

**Prerequisites:** Git, Docker, and bot credentials — a [Telegram bot token](https://core.telegram.org/bots#how-do-i-create-a-bot) from BotFather, and (optionally) a [Twilio](https://www.twilio.com/try-twilio) account for WhatsApp/SMS.

```bash
git clone https://github.com/vasuki3009/linkguard.git
cd linkguard
cp compose.env.example compose.env   # fill in TELEGRAM_BOT_TOKEN and, optionally, Twilio credentials
docker compose up --build -d
```

The Java backend starts on `:8080`, the ML service on `:8001`.

```bash
curl http://localhost:8080/actuator/health   # {"status":"UP"}
curl http://localhost:8001/health            # ML service health + model_version
```

Message your bot on Telegram with any URL to see a live verdict.

### Tests

```bash
mvn test                              # Java tests
cd ml_service && pytest               # Python tests
```

## Configuration

All credentials are read from environment variables; `compose.env.example` is the template.

| Variable | Required | Description |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | yes | Bot token from BotFather |
| `TELEGRAM_WEBHOOK_SECRET` | no | Secret token for `X-Telegram-Bot-Api-Secret-Token` validation (webhook mode only) |
| `TWILIO_ACCOUNT_SID` | no | Twilio account SID (WhatsApp/SMS) |
| `TWILIO_AUTH_TOKEN` | no | Twilio auth token; also validates inbound webhook signatures |
| `ML_SERVICE_URL` | no | Default `http://ml-service:8001` inside Docker Compose |
| `ML_SERVICE_TIMEOUT_MS` | no | Default `3000` — ML call timeout before falling back to rule-engine-only scoring |

## Model evaluation

Evaluated with **domain-grouped K-fold** splits and **path-matched benign controls**, specifically to prevent the dataset artifacts described in [Engineering story](#engineering-story-when-098-accuracy-was-a-lie) from inflating the numbers.

| Metric | Value |
|---|---|
| PR-AUC | 0.694 |
| Recall @ 1% FPR | 0.297 |
| Training set | 8,000 phishing URLs across 6,286 distinct domains |

## Security

- **SSRF protection** — every redirect hop re-resolves DNS and re-validates the IP against loopback, site-local, link-local, multicast, wildcard, and CGN ranges before connecting; max 5 hops, 2s connect / 3s read timeouts.
- **Webhook integrity** — Twilio `RequestValidator` signature checks on WhatsApp; Telegram secret-token header checked with `MessageDigest.isEqual` (constant-time comparison, resistant to timing attacks).
- **Abuse controls** — Caffeine-based message deduplication and per-user rate limiting.
- **Input validation** — URL length, scheme (http/https only), and control-character checks before any network call is made.
- **Secrets** — all credentials read from environment variables; nothing hardcoded or committed. Large model artifacts (`*.joblib`) are gitignored and trained at Docker build time rather than committed to the repository.

## Limitations

- **No hosted deployment yet.** The bot runs via `docker compose up` on whatever machine hosts it; there is no always-on cloud instance. If the host machine is off, the bot is offline.
- **In-memory state.** Deduplication and rate-limit counters live in a single process's memory and reset on restart; they are not shared across replicas.
- **Two Telegram code paths exist in the codebase** (`TelegramController.java` for webhook mode, `TelegramBot.java` for long polling) — only one is active at a time depending on configuration, which was a real source of confusion during development (see [Engineering story](#engineering-story-when-098-accuracy-was-a-lie)).
- **ML service unavailability degrades gracefully but silently reduces signal.** If the FastAPI service is unreachable or times out, verdicts fall back to the rule engine alone — still functional, but without the ML model's contribution.
- **The phishing feed has false positives from shared-hosting domains** (e.g. `sites.google.com` pages used for phishing look like `google.com` in a naive substring check); the allowlist mitigates known cases but is manually maintained.

## Future work

- Deploy the backend to a cloud host so the bot is always reachable, not just when a local machine is running it.
- Persist rate-limit and dedup state (e.g. Redis) so it survives restarts and works across multiple replicas.
- Unify the Telegram handling into a single code path (webhook-based) and remove the unused long-polling or webhook class.
- A simple landing page with live bot statistics (verdicts served, phishing domains tracked).
- Expand the phishing feed sources and automate allowlist maintenance instead of hand-curating it.

## Project layout

```
flink-bot/
├── src/main/java/com/fakelinkbot/
│   ├── bot/                  # Telegram long-polling bot
│   ├── controller/           # REST webhooks (Telegram, WhatsApp, analyze)
│   ├── service/              # NLP orchestration, blocklist, allowlist, SSRF-safe client
│   ├── analyzer/             # Rule-based URL/content analysis
│   ├── config/               # Bot, CORS, Twilio, WebSocket config
│   └── model/                # Shared result types
├── src/test/java/            # Backend tests
├── ml_service/
│   ├── app.py                # FastAPI scoring endpoint
│   └── training/             # Feature extraction, dataset build, training scripts
├── docker-compose.yml
└── .github/workflows/ci.yml
```

## License

Released under the [MIT License](LICENSE).
