# LinkGuard controls on canonicalized data (v2_1)

Regenerate this whole folder (report.md, results.json, data_stats.json) with one command:

    cd ml_service/training && python train_controls.py

(needs data/urls.csv from build_dataset.py; experiments default to A, D and E; seed 42, 100 trees, permutation importance on 3000 hold-out rows x 2 repeats)

Hold-out has 1557 phishing URLs (dev pools 6443).

## Data stats (data/urls.csv)

| | phishing | benign |
|---|---|---|
| rows | 8000 | 22453 |
| unique registered domains | 6286 | 14691 |
| fraction with subdomain | 0.4522 | 0.4895 |
| fraction https | 0.7401 | 0.8012 |
| fraction with path/query | 0.7866 | 0.3999 |

phishing rows per source: {'phishingdb': 7938, 'openphish': 62}

top 10 phishing registered domains: [['fleek.co', 20], ['justns.ru', 20], ['qwo231sdx.club', 20], ['mybluehost.me', 20], ['weeblysite.com', 20], ['gitbook.io', 20], ['codeanyapp.com', 20], ['godaddysites.com', 20], ['webcindario.com', 20], ['buyvenoms.com', 20]]

benign rows per source: {'umbrella': 13999, 'tranco': 7936, 'umbrella_hosting': 518}

top 10 benign registered domains: [['googlevideo.com', 633], ['ezviz7.com', 255], ['fbcdn.net', 218], ['office.net', 180], ['gvt1.com', 171], ['hicloudcam.com', 136], ['webex.com', 116], ['23.in-addr.arpa', 112], ['2.ip6.arpa', 106], ['icloud.com', 105]]

Registered domains in both classes: 36

| experiment | #feat | holdout PR-AUC | holdout recall@1%FPR | dPR-AUC vs A | dRecall vs A | CV PR-AUC | CV recall@1%FPR | top 3 features (permutation importance) |
|---|---|---|---|---|---|---|---|---|
| A baseline | 22 | 0.9084 | 0.7084 | +0.0000 | +0.0000 | 0.9106 | 0.6866 | path_length (0.206), path_depth (0.066), tld_risk (0.040) |
| D host-only+no-scheme | 21 | 0.5896 | 0.1631 | -0.3188 | -0.5453 | 0.6087 | 0.1436 | tld_risk (0.092), num_dots (0.075), host_length (0.062) |
| E path-matched benign | 22 | 0.6939 | 0.2967 | -0.2145 | -0.4117 | 0.7077 | 0.2777 | suspicious_keyword_count (0.185), host_length (0.099), tld_risk (0.070) |
| cross-source (OpenPhish->URLhaus) | - | SKIPPED | SKIPPED | - | - | - | - | needs >= 200 phishing domains in BOTH openphish and urlhaus; data has phishing domains per source = {'openphish': 55, 'phishingdb': 6231}. URLhaus download failed (HTTP 410), see build_dataset.py --urlhaus-file. |

## Top 5 permutation importances (hold-out, drop in average precision)

**A baseline**

- path_length: 0.2060
- path_depth: 0.0661
- tld_risk: 0.0402
- url_length: 0.0329
- subdomain_count: 0.0307

**D host-only+no-scheme**

- tld_risk: 0.0922
- num_dots: 0.0751
- host_length: 0.0621
- url_length: 0.0581
- subdomain_count: 0.0558

## Computed summary (generated from the numbers above, no hand-written claims)

- D host-only+no-scheme: PR-AUC 0.5896 (-0.3188 vs A), recall@1%FPR 0.1631 (-0.5453 vs A); top feature tld_risk
- E path-matched benign: PR-AUC 0.6939 (-0.2145 vs A), recall@1%FPR 0.2967 (-0.4117 vs A); top feature suspicious_keyword_count
- A baseline top feature: path_length
- Hold-out phishing URLs: 1557; one URL moves recall by 0.0006, so small differences are noise. Single seed and split.
