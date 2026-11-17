package com.fakelinkbot.service;

import com.fakelinkbot.analyzer.RiskScorer;
import com.fakelinkbot.analyzer.UrlAnalyzer;
import com.fakelinkbot.model.AnalysisResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class NlpService {

    private static final Logger log = LoggerFactory.getLogger(NlpService.class);
    private final UrlAnalyzer urlAnalyzer = new UrlAnalyzer();
    private final RiskScorer  riskScorer  = new RiskScorer();
    private SafeHttpClient safeHttpClient = new SafeHttpClient();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private PhishingFeedService feedService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private TrancoAllowlist trancoAllowlist;

    /** Base URL of the FastAPI scoring service (ml_service/app.py). */
    @org.springframework.beans.factory.annotation.Value("${ml.service.url:http://localhost:8001}")
    private String mlServiceUrl = "http://localhost:8001";

    @org.springframework.beans.factory.annotation.Value("${ml.service.timeout-ms:3000}")
    private int mlTimeoutMs = 3000;

    void setSafeHttpClient(SafeHttpClient client) { this.safeHttpClient = client; }
    void setFeedService(PhishingFeedService svc) { this.feedService = svc; }
    void setTrancoAllowlist(TrancoAllowlist list) { this.trancoAllowlist = list; }

    // ── Main analyze method — uses BOTH engines ──
    public AnalysisResult analyze(String message) {
        try {
            String url = extractUrl(message);

            if (url == null) {
                return buildResult("No red flags found", 0, "Java Analyzer", new ArrayList<>());
            }

            // Blocklist check on input URL (before any network I/O)
            String inputHost = UrlAnalyzer.extractHost(url);
            String inputRd = inputHost != null ? UrlAnalyzer.registeredDomain(inputHost) : null;
            if (feedService != null && inputRd != null && feedService.isKnownPhishing(inputRd)) {
                return buildResult("DANGEROUS", 95, "Phishing Feed",
                        new ArrayList<>(List.of("Domain found in phishing feed")));
            }

            // Tranco top-10K allowlist: trusted domains skip redirect chain, rules, and ML
            if (trancoAllowlist != null && inputRd != null) {
                boolean trusted = trancoAllowlist.isTrusted(inputRd);
                log.info("VERDICT_DEBUG: registeredDomain={} isTrusted={} trancoSize={}", inputRd, trusted, trancoAllowlist.size());
                if (trusted) {
                    log.info("VERDICT_DEBUG: short-circuiting to 'No red flags found' via Tranco allowlist");
                    return buildResult("No red flags found", 0, "Tranco Allowlist", new ArrayList<>());
                } else {
                    log.info("VERDICT_DEBUG: domain not trusted reason='{}', next check → redirect chain + rules+ML", trancoAllowlist.rejectReason(inputRd));
                }
            } else if (trancoAllowlist == null) {
                log.info("VERDICT_DEBUG: trancoAllowlist is null, skipping Tranco check");
            }

            // Follow redirect chain (only for untrusted domains)
            SafeHttpClient.Result chainResult = safeHttpClient.follow(url);
            System.out.println("Redirect chain: " + chainResult.getChain());

            List<String> reasonList = new ArrayList<>();
            if (chainResult.getChain().size() > 1) {
                reasonList.add("Redirect chain: " + chainResult.chainSummary(3));
            }
            if (chainResult.isRejected()) {
                reasonList.add("Redirect chain blocked: " + chainResult.getRejectionReason());
            }

            // Blocklist check on redirect chain destinations
            if (feedService != null) {
                for (String chainUrl : chainResult.getChain()) {
                    String host = UrlAnalyzer.extractHost(chainUrl);
                    if (host != null) {
                        String rd = UrlAnalyzer.registeredDomain(host);
                        if (feedService.isKnownPhishing(rd)) {
                            reasonList.add("Domain found in phishing feed");
                            if (chainResult.getChain().size() > 1) {
                                reasonList.add(0, "Redirect chain: " + chainResult.chainSummary(3));
                            }
                            return buildResult("DANGEROUS", 95, "Phishing Feed", reasonList);
                        }
                    }
                }
            }

            // Score the input URL
            AnalysisResult inputResult = scoreUrl(url);

            // If the final URL differs, score it too and take the worse
            String finalUrl = chainResult.getFinalUrl();
            AnalysisResult bestResult = inputResult;
            if (!chainResult.isRejected() && !finalUrl.equals(url)) {
                AnalysisResult finalResult = scoreUrl(finalUrl);
                if (finalResult.getScore() > inputResult.getScore()) {
                    bestResult = finalResult;
                }
            }

            // If chain was rejected, bump to at least SUSPICIOUS
            if (chainResult.isRejected() && bestResult.getScore() < 35) {
                bestResult.setScore(50);
                bestResult.setLevel("SUSPICIOUS");
            }

            reasonList.addAll(bestResult.getReasons());
            bestResult.setReasons(reasonList);
            relabelSafe(bestResult);
            return bestResult;

        } catch (Exception e) {
            e.printStackTrace();
            return buildResult("No red flags found", 0, "Java Analyzer", new ArrayList<>());
        }
    }

    AnalysisResult scoreUrl(String url) {
        StringBuilder reasons = new StringBuilder();
        int ruleScore = urlAnalyzer.analyze(url, reasons);

        AnalysisResult mlResult = callMlService(url);

        int finalScore = ruleScore;
        String analyzedBy = "Java Rule Engine (ML check unavailable)";
        boolean mlUsed = mlResult != null;

        if (mlResult != null) {
            if (mlResult.getScore() > ruleScore) {
                finalScore = mlResult.getScore();
            }
            analyzedBy = "Java + Python ML";
        }
        List<String> reasonList = new ArrayList<>();
        for (String line : reasons.toString().split("\n")) {
            if (!line.trim().isEmpty()) reasonList.add(line.trim());
        }
        if (mlUsed) {
            for (String r : mlResult.getReasons()) reasonList.add("ML: " + r);
        } else {
            reasonList.add("ML check unavailable - verdict is based on rule engine only");
        }

        return buildResult(riskScorer.getLevel(finalScore), finalScore, analyzedBy, reasonList);
    }

    /**
     * POST {mlServiceUrl}/v1/score. Returns null ("ML unavailable") on a connection failure,
     * timeout, any non-200 status (e.g. 503) or an unparseable response.
     */
    AnalysisResult callMlService(String url) {
        try {
            com.fasterxml.jackson.databind.ObjectMapper mapper =
                    new com.fasterxml.jackson.databind.ObjectMapper();
            String json = mapper.writeValueAsString(java.util.Map.of("url", url));

            java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder()
                    // JDK's default HTTP/2 cleartext upgrade makes uvicorn drop the request body (HTTP 422)
                    .version(java.net.http.HttpClient.Version.HTTP_1_1)
                    .connectTimeout(java.time.Duration.ofMillis(mlTimeoutMs))
                    .build();
            java.net.http.HttpRequest request = java.net.http.HttpRequest.newBuilder()
                    .uri(java.net.URI.create(mlServiceUrl.replaceAll("/+$", "") + "/v1/score"))
                    .header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(json))
                    .timeout(java.time.Duration.ofMillis(mlTimeoutMs))
                    .build();

            java.net.http.HttpResponse<String> response =
                    client.send(request, java.net.http.HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                System.out.println("ML unavailable: HTTP " + response.statusCode());
                return null;
            }

            com.fasterxml.jackson.databind.JsonNode node = mapper.readTree(response.body());
            String tier = node.path("tier").asText("");
            if (!node.hasNonNull("score") || tier.isEmpty()) {
                System.out.println("ML unavailable: malformed response");
                return null;
            }
            double p = node.get("score").asDouble();

            List<String> reasons = new ArrayList<>();
            for (com.fasterxml.jackson.databind.JsonNode r : node.path("top_reasons")) {
                reasons.add(r.asText());
            }

            AnalysisResult r = new AnalysisResult();
            r.setLevel(levelFromTier(tier));
            r.setScore(tierScore(tier, p));
            r.setAnalyzedBy("Python ML Model");
            r.setReasons(reasons);
            return r;

        } catch (Exception e) {
            System.out.println("ML unavailable: " + e.getClass().getSimpleName());
            return null;
        }
    }

    static String levelFromTier(String tier) {
        switch (tier) {
            case "DANGEROUS":  return "DANGEROUS";
            case "SUSPICIOUS": return "SUSPICIOUS";
            default:           return "SAFE";
        }
    }

    /** 0-100 score consistent with RiskScorer's bands (>=70 DANGEROUS, >=35 SUSPICIOUS). */
    static int tierScore(String tier, double probability) {
        int s = (int) Math.round(Math.max(0.0, Math.min(1.0, probability)) * 100);
        switch (tier) {
            case "DANGEROUS":  return Math.max(70, s);
            case "SUSPICIOUS": return Math.max(35, Math.min(69, s));
            default:           return Math.min(34, s);
        }
    }

    // ── Extract URL from message text ──
    public String extractUrl(String text) {
        if (text == null) return null;

        // First try full URL with http/https
        Pattern p = Pattern.compile("https?://[\\w\\-._~:/?#\\[\\]@!$&'()*+,;=%]+");
        Matcher m = p.matcher(text);
        if (m.find()) return m.group();

        // Try plain URL — match LONGEST domain possible
        Pattern plain = Pattern.compile(
                "(?:^|\\s)((?:[\\w\\-]+\\.)+[a-z]{2,}(?:/[\\S]*)?)"
        );
        Matcher pm = plain.matcher(text);
        String longest = null;
        while (pm.find()) {
            String found = pm.group(1).trim();
            if (longest == null || found.length() > longest.length()) {
                longest = found;
            }
        }
        if (longest != null) return "http://" + longest;

        return null;
    }
    private static void relabelSafe(AnalysisResult r) {
        if ("SAFE".equals(r.getLevel())) r.setLevel("No red flags found");
    }

    // ── Helper ──
    private AnalysisResult buildResult(String level, int score,
                                       String analyzedBy, List<String> reasons) {
        AnalysisResult r = new AnalysisResult();
        r.setLevel(level);
        r.setScore(score);
        r.setAnalyzedBy(analyzedBy);
        r.setReasons(reasons);
        return r;
    }
}