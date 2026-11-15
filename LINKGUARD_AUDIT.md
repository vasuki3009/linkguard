# LinkGuard Audit (repo: `D:\flink-bot`, branch `master`, 1 commit `3cb6151`)

Scope: read-only audit. Only this file was written. No secret values appear below, only file paths and key names.
Not done: `mvn test` / `mvn package` (they write to `target/`; and there are no tests, see §6). Nothing was started or run (no Spring, no Python server).
Naming note: the code calls itself "Fake Link Detection Bot" (`pom.xml:12`, `FakeLinkBotApplication.java:9`); "LinkGuard" appears only in the web UI (`monitor.js:8`, `login.html`). The frontend folder is `linksafety-web`.

---

## 1. Summary table

| Area | What exists | Missing / NOT FOUND |
|---|---|---|
| Backend | Spring Boot 3.2.2, Java 17 (`pom.xml:17,21`), packages `com.fakelinkbot.*` | No service/repository layer, no DTO validation |
| WhatsApp (Twilio) | `POST /api/whatsapp/webhook` returning TwiML (`WhatsAppController.java:22`) | **No `X-Twilio-Signature` validation** (NOT FOUND). Twilio SDK is only used for `Twilio.init` (`TwilioConfig.java:19`) |
| Telegram | Two competing implementations: long-polling `TelegramBot.java` and webhook `TelegramController.java` | **No secret-token header check** (NOT FOUND). Webhook path is broken (see §2) |
| ML | RandomForest pickles (`ml_service/phishing_model.pkl`, `python/ml_model.pkl`), FastAPI + Flask servers | Shipped model cannot score what the extractor produces (4 vs 18 features). No notebook, no metrics file, no threshold tuning |
| Dataset | 100 hand-typed URLs in `download_dataset.py`; stale `features_dataset.csv` (60 rows, 4 features); `dataset.csv` (4 rows) | No real dataset (no PhishTank/Kaggle etc.), despite the name `download_dataset.py` |
| Rules engine | `UrlAnalyzer` keyword and blocklist scoring (`UrlAnalyzer.java`) | No URL parsing; all matching is substring on the raw string |
| Data store | NONE (no DB, Redis, files) | No persistence, cache or dedup |
| Tests | NONE (`src/test` does not exist) | No unit, integration or ML tests |
| CI/CD / Docker | NONE | No Dockerfile, compose, GitHub Actions, health or metrics for the Java app |
| Docs | Only the default Vite README in `linksafety-web/README.md` | **No root README** |
| Security | CORS limited to `localhost:5173` on `/api/**` | Hard-coded secrets, no auth, no rate limit, SSRF-capable fetcher (dead code), see §4 |

---

## 2. Architecture and request flow

### 2.1 Components

```
WhatsApp --Twilio--> POST /api/whatsapp/webhook (WhatsAppController)  --\
Telegram (polling)--> TelegramBot.onUpdateReceived                      +--> NlpService.analyze
Telegram (webhook)--> POST /api/telegram/webhook (TelegramController)  --/     |-- UrlAnalyzer (Java rules)
React app --------->  POST /api/analyze (AnalyzeController)  -----------/     '-- HTTP GET 127.0.0.1:8001/predict (Python)
                                                                  results --> STOMP /topic/alerts --> monitor.html
```

Entry points (all in `src/main/java/com/fakelinkbot/`):

| Route / handler | Method | Does | Signature / secret check |
|---|---|---|---|
| `controller/WhatsAppController.java:22` `/api/whatsapp/webhook` | POST (form `Body`, `From`) | `NlpService.analyze`, STOMP push, TwiML reply | **None** |
| `bot/TelegramBot.java:39` `onUpdateReceived` (long polling, registered in `config/BotConfig.java:19-30`) | n/a | analyze, STOMP push, reply via `execute` | n/a (polling; no webhook secret needed) |
| `controller/TelegramController.java:23` `/api/telegram/webhook` | POST (JSON) | Calls Python on port 5000, then `NlpService`, replies via raw `RestTemplate` | **None** (`X-Telegram-Bot-Api-Secret-Token` NOT FOUND) |
| `controller/AnalyzeController.java:18` `/api/analyze` | POST `{url}` | `nlpService.analyze(url)` | None (CORS only) |
| `controller/OnboardingController.java:17` `/api/onboard/twilio-info` | GET `?userEmail=` | Returns Twilio sandbox number and join keyword (the `userEmail` param is ignored) | None |
| `controller/HomeController.java:9` `/` | GET | redirect to `/login.html` | n/a |
| `/ws` STOMP/SockJS (`config/WebSocketConfig.java:22`) | WS | Broadcasts `/topic/alerts` to anyone | `setAllowedOriginPatterns("*")` and no auth |

### 2.2 Trace of one URL (WhatsApp path), message `"check http://paypa1-secure.tk/login"`

1. Twilio POSTs to `WhatsAppController.receiveMessage` (`:23`). `Body` and `From` are logged at `:27-28`.
2. `NlpService.analyze(message)` (`NlpService.java:20`).
3. `NlpService.extractUrl` (`:113`): regex `https?://[\w\-._~:/?#\[\]@!$&'()*+,;=%]+` (`:117`) matches `http://paypa1-secure.tk/login`. If there is no scheme, a fallback regex (`:122`) prepends `http://`. There is no other normalization: no lowercasing (done later in the rules), no punycode, no unshortening, no trailing-punctuation trimming.
4. `UrlAnalyzer.analyze(url, reasons)` (`UrlAnalyzer.java:66`): lowercases. Trusted-domain substring check returns 0 (`:71-73`). Known-fake substring check returns 90 (`:76-82`). Then number substitution +60 (`paypa1`, `:86-95`), brand-hyphen +50 (`:98-105`), shortener +40, suspicious TLD +35 (`.tk/` matches at `:119`), keywords +15 each (max 2, `:127-134`), IP +30. Result is capped at 100.
5. `NlpService.callMlService(url)` (`:64`): `GET http://127.0.0.1:8001/predict?url=<encoded>` with a new `HttpClient` per call, 5s timeouts (`:69-85`). It parses `score` and `level` (`:95-96`). Any exception returns `null` (`:107-110`).
6. Combine (`:36-45`): `final = max(ruleScore, mlScore)`. `analyzedBy` becomes `"Java + Python ML"` whenever ML returned any JSON, **including the fail-open `score:0` error payload** (see §3).
7. `RiskScorer.getLevel` (`RiskScorer.java:5-9`): >=70 DANGEROUS, >=35 SUSPICIOUS, otherwise SAFE. These are hard-coded; `risk.*.threshold` in `application.properties:17-18` is never read.
8. Back in the controller (`WhatsAppController.java:42-51`): builds the alert map and calls `messagingTemplate.convertAndSend("/topic/alerts", alert)`, then builds the reply text (`:55-82`) and returns `<Response><Message>...` (`:84`).

Side bugs in this flow:
- `WhatsAppController.java:84` concatenates the user-controlled URL/reasons into XML **without escaping**. A URL containing `&` (very common in query strings) or `<` produces invalid TwiML, so Twilio sends no reply. This is also an XML injection issue.
- `url` can be `null` for plain text: the safe branch prints `"URL: null"` (`:58`), because `url` is not null-guarded in the reply (only in the alert map at `:46`).
- `nlpService.analyze` swallows all exceptions and returns `SAFE/0` (`NlpService.java:58-61`), which is fail-open.

### 2.3 Telegram webhook path is non-functional as written
`TelegramController.java:42` calls `POST http://127.0.0.1:5000/predict`. Neither server returns what it reads at `:52-53`:
- `ml_service/flask_server.py` returns `prediction` as an **int** (`:61`), so the cast `(String) result.get("prediction")` at `:52` throws `ClassCastException`.
- `python/ml_server.py` returns only `ml_score` (`:89`), so `result.get("confidence")` is null and `.toString()` throws an NPE at `:53`.
- Also `(Integer) chat.get("id")` (`:35`) overflows for Telegram chat IDs above 2^31 (`Long` is deserialized), and `extractUrl` returns the whole message if there is no URL (`:108`). Errors are swallowed (`:80-83`) and the user gets no reply.

The long-polling `TelegramBot` is the path that works. If both are active, they are two independent implementations.

### 2.4 Sync vs async
Fully synchronous. No `@Async`, queues, executors or `@EnableAsync` (grep: NOT FOUND). Each webhook blocks a servlet thread on the Python call (up to 5s connect + 5s read) **and** Twilio expects a response within ~15s. There is no webhook dedup, so retries re-run everything.

---

## 3. Features

Two independent, **inconsistent** implementations, plus a third Flask one. No feature makes a network call (no WHOIS/DNS/HTTP) in either the Java rules or the Python extractors. The only fetcher, `ContentAnalyzer`, is dead code (§4).

### 3.1 Java rule features (`UrlAnalyzer.java`), additive scoring, not ML

| Feature | How computed | Lines |
|---|---|---|
| Trusted domain, returns 0 | `lowerUrl.contains(domain)` over 24 domains | 25-32, 71-73 |
| Known fake domain, returns 90 | substring over 22 domains | 34-45, 76-82 |
| Number substitution, +60 | substring list (15 patterns) | 59-64, 86-95 |
| Brand-hyphen, +50 | substring `"sbi-"`, `"amazon-"`, ... | 47-56, 98-105 |
| URL shortener, +40 | substring | 12-16, 108-115 |
| Suspicious TLD, +35 | `endsWith(tld)` or `contains(tld + "/")` | 7-10, 118-124 |
| Phishing keyword, +15 each (max 2) | substring | 18-23, 127-134 |
| IP address, +30 | regex `.*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}.*` | 137-140 |

Correctness issues (all from substring matching on the whole URL):
- **Trusted-domain bypass.** `http://google.com.evil.tk/login` and `http://evil.tk/?u=google.com` both return **0 / SAFE** (`:71-73`). Because the trusted check runs first and returns early, an attacker only needs to include `github.com` or `apple.com` anywhere in the string.
- The dataset itself contains `paypal.com.phishing-site.net` and `accounts.google.com.verify-now.tk` (`download_dataset.py:~25-34`) as phishing, which the Java engine would label safe.
- False positives: `"won"`, `"free"`, `"update"` are matched as substrings, so `renown`, `freedom` and similar hit. `.link` and `.site` TLDs are listed.
- `t.co` in `URL_SHORTENERS` matches `microsoft.co`, `cat.com`... any string containing `t.co`.
- `".ml"` and `.ga` are matched with `contains(tld + "/")`, so `http://x.com/.ml/` hits.

### 3.2 Python features, `ml_service/feature_extractor.py` (18 features, used by `ml_service/flask_server.py`)

| # | Feature | How computed | Line |
|---|---|---|---|
| 1 | url_length | `len(url)` | 12 |
| 2 | has_https | `startswith('https')` | 15 |
| 3 | dot_count | `url.count('.')` | 18 |
| 4 | suspicious_word | any of 20 words in URL | 21-26 |
| 5 | has_ip | regex | 29-30 |
| 6 | hyphen_in_domain | `'-' in domain` | 33 |
| 7 | suspicious_tld | substring over 14 TLDs | 36-40 |
| 8 | is_shortener | substring | 43-46 |
| 9 | digit_count | count digits | 49 |
| 10 | special_char_count | `@_=?&%#` | 52-53 |
| 11 | subdomain_count | `len(domain.split('.')) - 2` | 56 |
| 12 | path_length | `'/'.join(url.split('/')[3:])` | 59 |
| 13 | brand_in_subdomain | brand in **first label** | 62-67 |
| 14 | number_substitution | regex `[a-z]0[a-z]\|[a-z]1[a-z]` (matches `ab1cd`, `hotel1x`) | 70-71 |
| 15 | fake_domain_pattern | substring list | 74-78 |
| 16 | is_http | `startswith('http://')` | 81 |
| 17 | is_long_url | `len > 75` | 84 |
| 18 | has_at_symbol | `'@' in url` | 87 |

Issues:
- `is_http` and `has_https` are almost perfectly redundant; `is_long_url` duplicates `url_length`.
- Feature 15 contains literal strings `'phishing'`, `'scam-'`, `'-fake'`, `'fraud-'`. Features 4 and 15 encode label information (the dataset's own phishing URLs include hosts like `phishing-site.net`), which is a **label leak**.
- `domain` keeps the port and userinfo (`re.sub(...).split('/')[0]`), so `user:pw@host` breaks `subdomain_count`.
- No `urlparse`, no handling of `www.`, no handling of ccTLD `co.uk`.

### 3.3 Third extractor, `python/ml_server.py:22-42` (9 features)
`len`, dot count, hyphen count, not-https, IP-in-host, suspicious-word count (8 words), suspicious TLD, domain entropy, has `@`. Docstring says "Java does the full version" (`:23`), but Java produces **no** feature vector at all.

### 3.4 Where extraction happens, and the differences
- Java: rule scoring only, no features sent to ML. Java sends the **raw URL**; Python extracts. So there is no train/serve skew between Java and Python by design, but there are **three different Python/Java rule sets** with different keyword, TLD and shortener lists (e.g. Java has `.link`, `.site`, no `.club`; Python `ml_service` has `.club`, `.co.cc`, no `.link`).
- `ml_service/` extractor (18 features) vs the saved model (4 features): see §4.

---

## 4. ML details

### 4.1 Artifacts and how the backend calls them
| Item | Path | Notes |
|---|---|---|
| Training code | `ml_service/train_model.py` | No notebooks (NOT FOUND) |
| Model A | `ml_service/phishing_model.pkl` (83,497 B) | RandomForest, 100 trees, **`n_features_in_ = 4`**, names `url_length, has_https, dot_count, suspicious_word` (verified by loading with joblib) |
| Model B | `python/ml_model.pkl` (30,486 B) | RandomForest, 50 trees, 9 features, matches `python/ml_server.py` |
| FastAPI server | `ml_service/flask_server.py` (file name says Flask, code is FastAPI) | `GET/POST /predict`, `GET /health`. **No port is set anywhere**; Java expects `:8001` and `TelegramController` expects `:5000`. No uvicorn command exists in the repo |
| Flask server | `python/ml_server.py` | `POST /predict` only, returns `{ml_score}`, listens on 5000 |
| Backend call | `NlpService.java:64-111` | `GET http://127.0.0.1:8001/predict?url=` (hard-coded; `python.api.url` and `python.api.enabled` in properties are **unused**, `application.properties:13-14`) |

Which server Java can talk to: only `ml_service/flask_server.py` run on port 8001 returns `score` and `level`. `start_all.bat` starts `python/ml_server.py` on 5000 (and from a different path, `D:\flinkbot\python`, not this `D:\flink-bot`), which Java's analyze path **does not call**.

### 4.2 Critical: the ML path fails open and is effectively inactive
Reproduced read-only, by loading `phishing_model.pkl` and calling the current extractor:

```
extractor features: 18
predict error: X has 18 features, but RandomForestClassifier is expecting 4 features as input.
```

`flask_server.py:66-74` catches this and returns `{"score": 0, "level": "SAFE", "error": ...}` with HTTP 200. `NlpService` reads `score=0` successfully, so the UI/bot reports `"Java + Python ML"` (`NlpService.java:44`) while the verdict comes entirely from the Java rules (`max(rule, 0)`). The ML component currently contributes nothing, and it is mislabeled as contributing.
Also: `list(features.values())` (`flask_server.py:39`) is order-dependent and passes a bare array to a model fitted with feature names (sklearn warning).

### 4.3 Dataset
- Source: URLs are typed by hand in `ml_service/download_dataset.py:5-80` (50 phishing + 50 safe = 100 URLs). Several phishing entries look copied from public lists (e.g. `sretaw.com`, `mp3raid.com`, `killsometime.com`) and several "phishing" entries are legitimate sites (`www.pashminaonline.com/pure-pashminas`, `blog.demo.net/dashboard/login`). No provenance is documented.
- Committed data does **not** match the script: `ml_service/features_dataset.csv` has **60 rows, 5 columns** (`url_length, has_https, dot_count, suspicious_word, label`), labels **30 / 30**. It has no URL column. The script would write 100 rows x 19 columns. `ml_service/dataset.csv` has **4 rows** (`url,label`: google.com, login-bank.xyz, amazon.in, verify-paypal-alert.com).
- Note: `download_dataset.py` overwrites `features_dataset.csv` by running (`:~140`), and `feature_extractor.py:94-100` regenerates it from the 4-row `dataset.csv`. These two can produce different files, and neither reproduces the committed one.
- Column list: see above. Row count 60 (training) and 100 (script).

### 4.4 Split, seed, hyperparameters, CV
- `train_test_split(X, y, test_size=0.2, random_state=42)` (`train_model.py:24-26`): **random row split, not stratified, not grouped by domain, not time-based**. Test set = 12 rows (8 class 0, 4 class 1; verified).
- `RandomForestClassifier()` with all defaults (`:30`), no `random_state`, so the model is not reproducible. (`python/ml_server.py:70` does set `n_estimators=50, random_state=42`.)
- No cross-validation, no tuning, no class weights.
- `python/ml_server.py:44-75` can retrain on **16 hard-coded URLs** (8 phish / 8 safe) if the pickle is missing.

### 4.5 Reported metrics
- Reported only as stdout at training time (`train_model.py:39-45`: accuracy and confusion matrix). No README, notebook, log or results file stores any numbers (NOT FOUND).
- I recomputed, read-only, with the same split: the saved model scores **accuracy 1.0 on the 12-row test split and 1.0 on all 60 rows** (4-feature input). It was trained on the training portion of these same rows, so the "all 60" figure is training-contaminated, and the 12-row figure has huge variance (one error = 8 points).
- Precision/recall/F1/ROC/PR are not computed anywhere.

### 4.6 Threshold
- ML: `flask_server.py:49-54`: `score = int(p_phish*100)`; >=70 DANGEROUS, >=35 SUSPICIOUS. Hard-coded, not tuned on any data. Java `RiskScorer.java:6-7` uses the same 70/35. `application.properties` declares 30/60 (`:17-18`), which **disagrees** with the code and is unused.
- `TelegramController` uses the class label `prediction` (no threshold).

### 4.7 Leakage and quality checks (run on `features_dataset.csv`)
- 60 rows but **only 42 unique feature vectors** (18 duplicate rows, 30%). With the 4-feature representation the model sees no URL at all.
- Using the same split as `train_model.py`: **4 of 12 test rows have a feature vector identical to a training row.** So the test score is partly memorization.
- No vector appears with both labels (0 conflicts), but only because 4 coarse features are in play.
- Domain-overlap check: **not possible on the committed CSV** (it has no URL column). Reading `download_dataset.py` by eye: the same hosts recur with different paths (`bit.ly/...` x2, `tinyurl.com/...` x2, `192.168.*`, `paypal.com.*` x several), and `www.amazon.in/com`, `www.paypal.com` are labeled safe while `paypal-*` are phish. With a random split these would straddle train/test.
- Label leakage via hand-picked keyword features (`suspicious_word` contains the literal `"phishing"` at `feature_extractor.py:24`; `fake_domain_pattern` has `'phishing'`, `'scam-'`, `'-fake'`).
- The synthetic safe class is all `https://www.<famous>.com`, so `has_https` and `url_length` are near-perfect shortcuts. The classifier learns "starts with https://www." rather than phishing characteristics. This is also why it would be weak against real https phishing.
- The sample check in `train_model.py:56-68` tests two URLs (`google.com`, `login-bank.xyz`), and `login-bank.xyz` is a training URL in `dataset.csv` and in `download_dataset.py`.

---

## 5. Security findings

| # | Sev | Finding | Where |
|---|---|---|---|
| S1 | **High** | **Hard-coded Telegram bot token** in source (`BOT_TOKEN`), committed in `3cb6151`. Must be revoked and rotated; deleting it from the file is not enough because it is in git history. | `controller/TelegramController.java:21` |
| S2 | **High** | **Secrets committed in `application.properties`** at HEAD: keys `telegram.bot.token`, `twilio.account.sid`, `twilio.auth.token`, `twilio.sandbox.keyword`. The working copy (uncommitted `M`) has already removed `twilio.auth.token` but still contains the others; the history still has all of them. (`git show HEAD:...` key names only.) | `src/main/resources/application.properties:8,24-26` |
| S3 | **High** | **No webhook authentication.** WhatsApp endpoint does not validate `X-Twilio-Signature`, and the Telegram webhook does not check the secret token. Anyone who finds the URL can inject messages, trigger analysis, push fake alerts onto the dashboard WebSocket and abuse outbound Telegram sends. | `WhatsAppController.java:22`, `TelegramController.java:23` |
| S4 | **High** | **SSRF-capable fetcher present.** `ContentAnalyzer.fetchPageText` fetches any user URL with OkHttp, `followRedirects(true)`, no private/loopback/metadata-IP blocking, no scheme/port allowlist, no redirect limit, no response-size limit (`response.body().string()` loads the whole body). Timeouts exist (5s). **It is currently dead code**: nothing references `ContentAnalyzer` (grep over `src`: no usages) and `content.fetch.*` is therefore not wired. Wiring it in as-is would expose SSRF. | `analyzer/ContentAnalyzer.java:49-54,60-82` |
| S5 | Med | **Internal call injection via URL**: `callMlService` URL-encodes the value, so there is no injection into the Python call. OK. But the Python service on 127.0.0.1 has no auth, and `/predict` is also reachable externally if bound to 0.0.0.0 (no bind address in the repo). | `NlpService.java:69-71` |
| S6 | Med | **No auth on `/api/analyze`** and no rate limit: unbounded CPU and Python calls and no throttling for abuse. CORS (`CorsConfig.java:12-15`) does not stop non-browser clients. `@CrossOrigin` is duplicated on `AnalyzeController.java:12`. | `AnalyzeController.java:18` |
| S7 | Med | **WebSocket `/ws` is open to every origin with no auth**, and broadcast alerts include the sender's phone number (`from`, e.g. `whatsapp:+...`) and the URL. Anyone can subscribe to `/topic/alerts` and read other users' phone numbers and links. | `WebSocketConfig.java:22-24`, `WhatsAppController.java:43-51` |
| S8 | Med | **Dashboard "login" is client-side only** with a hard-coded demo credential in the page source; session is `localStorage.linkguard_user`. Provides no protection. The static pages (`/monitor.html`, `/js/monitor.js`) are served to all. | `static/login.html:136-142`, `static/js/monitor.js:8-11` |
| S9 | Med | **TwiML/XML injection and breakage**: unescaped user content in XML response. | `WhatsAppController.java:84` |
| S10 | Med | **Fail-open design**: any exception or ML error produces `SAFE / 0` (`NlpService.java:58-61`, `flask_server.py:27-35,66-74`). A bot that says "Safe to open!" when it crashed is a security-relevant defect. Replies also say "Safe to open!" for any score below 35, and the rules return 0 for anything containing a trusted-domain substring (§3.1). | as listed |
| S11 | Med | **Pickle loading**: `pickle.load` / `joblib.load` of repo files. Safe only while the files are trusted, and they are committed binaries with no checksum. | `python/ml_server.py:46-47`, `ml_service/flask_server.py:14` |
| S12 | Low | **Input validation**: no max length, no scheme check, no character filtering on `url` / `Body`. `Map.get("url")` may be null and `analyze(null)` returns SAFE. Regex `plain` at `NlpService.java:122` has nested quantifiers (`(?:[\w\-]+\.)+`) and may backtrack heavily on long inputs (ReDoS risk, unverified). | `NlpService.java:113-136` |
| S13 | Low | **Logging includes PII**: phone number (`From`) and full message body at `WhatsAppController.java:27-28`; Telegram first name and body at `TelegramBot.java:46-47`; the **full raw Telegram update** at `TelegramController.java:27`; full URLs at `NlpService.java:66,88` and `AnalyzeController.java:21`. All through `System.out`, with no log framework or redaction. | as listed |
| S14 | Low | **Actuator / admin endpoints**: Actuator is not a dependency (`pom.xml`), so there is no exposure. No admin or debug endpoints beyond the above. | `pom.xml` |
| S15 | Low | The frontend `axios.post("http://localhost:8017/api/analyze")` targets port 8017, but the server runs on 8080 (`application.properties:3`); the app is non-functional as-is. | `linksafety-web/src/App.jsx:14` |
| S16 | Low | XSS: `monitor.js` uses `innerHTML` but wraps URL and from values in `escapeHtml` (`:189, :261`). `alert.level` / `alert.score` are inserted unescaped but come from the server. Acceptable, but the `reasons` rendering was not checked line by line. | `static/js/monitor.js:191-205,256-262` |
| S17 | Low | Twilio and Telegram libs: `twilio:9.14.1` declared twice and two Telegram artifacts at different versions (6.9.7.1 starter and 6.8.0 core). Dependency versions were not scanned for CVEs. | `pom.xml:34-45,73-91` |

Startup behavior: with the current working copy `TwilioConfig` requires `twilio.auth.token` (`TwilioConfig.java:14`) with no default, and the property was deleted from the working `application.properties`, so the **app will fail to start** (unresolved placeholder) unless it is supplied by env or CLI. Not run, deduced from code and diff.

Git history: one commit only; the secret-bearing files are `TelegramController.java` and `application.properties` (confirmed by key names). No `.env` files exist or were ever committed (`git log --all --name-only`). `.gitignore` contains only `/target/` (`.gitignore:1`; `.idea/`, `__pycache__`, `*.pkl` handling is absent, and `ml_service/__pycache__/` shows as untracked).

---

## 6. Testing, CI, DevOps

- **Tests:** NONE. `src/test` does not exist; `spring-boot-starter-test` is declared (`pom.xml:67-71`) but unused. Python `ml_service/test_server.py` is a manual script posting to port 5000 (not a test; it would hit a server that returns a different shape). I did not run any suite (nothing to run, and `mvn` writes to `target/`).
- **Dockerfile / docker-compose / GitHub Actions / deploy scripts:** NOT FOUND.
- **Health / metrics / monitoring:** Java: none (no Actuator). Python: `/health` on both servers only.
- **Run instructions:** no README. `start_all.bat` hard-codes `D:\flinkbot\` (the repo is `D:\flink-bot`), starts `python/ml_server.py` (port 5000, a different service from the one Java calls on 8001), and `pip install flask scikit-learn` only (omits fastapi, uvicorn, joblib, pandas). The documented path will not give a working ML integration.
- Repo hygiene: empty files named `cd`, `dir`, `src/cd`, `src/type`, `python/[Help` (accidental shell output redirections); `.idea/*` is committed; `target/` (with a built jar) exists locally but is gitignored.
- Compiled artifacts in `target/` (`fake-link-bot-1.0.0.jar`) predate the working tree; not inspected.
- Duplicate ML code lives in two places (`ml_service/` and `python/`) with incompatible APIs.

---

## 7. Doc gaps

There is no root README. The only README is the unmodified Vite template (`linksafety-web/README.md`). Missing: purpose and threat model; architecture diagram; prerequisites; setup for Twilio sandbox and Telegram; which Python service to run and on which port; env var and secrets handling; API reference; sample inputs and outputs; screenshots or demo; dataset provenance; evaluation results; limitations; license.

README-vs-code claims (code banners and comments, since there is no README):
- Banner "Java 80% + Python ML 20%" (`FakeLinkBotApplication.java:10`): not measured anywhere.
- `model: "Random Forest (trained on real data)"` (`flask_server.py:63`): data is 100 hand-typed URLs.
- `r.setReasons(List.of("ML prediction: 12 URL features"))` (`NlpService.java:104`): the extractor has 18 (or 4 in the model, or 9 in the other server); 12 appears nowhere. This result is also discarded since only `getScore()` is used.
- Comment "Python ML Server (optional boost)" and the `python.api.enabled=false` flag (`application.properties:11-14`): the code ignores the flag and always calls Python.
- `ContentAnalyzer` doc says "No Python needed!" and implies page scanning is a feature, but it is never invoked.

Other defects / dead code:
- `TODO/FIXME/HACK/XXX` grep: **no matches** in the repo.
- Dead: `ContentAnalyzer` (whole class), `okhttp` dependency (only used there), `AnalysisResult.emoji`, `OnboardingController`'s `userEmail`, `risk.*` and `python.api.*` and `content.fetch.*` properties, and the `AnalysisResult` import in `TelegramController` (unused).
- Duplicated Twilio dependency (`pom.xml:73-77` and `:87-91`) and duplicate Telegram dependencies with different versions.
- `TelegramBot` is not a `@Component`; it is created in `BotConfig` and autowired fields work only because it is a `@Bean`. If registration fails, `telegramBotsApi` returns `null`, producing a null bean.
- `NlpService.analyze(text)` passes the entire message into URL extraction again, whereas the controllers had already extracted the URL (double extraction; the plain-domain fallback in `NlpService` means `WhatsApp` accepts bare domains but `TelegramBot` rejects them at `TelegramBot.java:51`: **inconsistent behavior across channels**).
- `TelegramBot` replies only to the first URL in the message; WhatsApp and Telegram both ignore additional URLs.
- Data/state: **no database, cache or idempotency** (NOT FOUND). No Twilio `MessageSid` or Telegram `update_id` dedup, so retried webhooks double-process and double-alert. Dashboard state lives in browser `localStorage`.

---

## 8. Open questions (not answerable from the repo)

1. Which Python service is meant to run in production, and on which port? Java calls 8001; Telegram controller calls 5000; `start_all.bat` starts 5000.
2. Was a different, larger dataset used to produce the 4-feature `phishing_model.pkl`? The committed CSV has 60 rows and the script has 100, and neither matches the extractor.
3. Have the Telegram and Twilio credentials in git history been revoked/rotated? (The repo can't tell, but they should be considered compromised.)
4. Is the Telegram webhook (`/api/telegram/webhook`) actually registered with Telegram via `setWebhook`, or only long polling? Both exist in code.
5. Is the Twilio sandbox the intended production setup, and how is the public webhook URL exposed (ngrok?)? Not documented.
6. Where do the reported project metrics (if any) come from? Nothing in the repo records them.
7. Is `linksafety-web` meant to talk to port 8017 (different backend build?) or is that a stale value?
8. Were the working-tree changes to `application.properties` (token removal) meant to be committed? The app will not start without `twilio.auth.token` being supplied externally.
9. Dependency CVEs, the ReDoS risk in `NlpService.java:122`, and runtime behavior were not tested; findings in those areas are from reading code only.
