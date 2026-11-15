package com.fakelinkbot.service;

import com.fakelinkbot.analyzer.RiskScorer;
import com.fakelinkbot.analyzer.UrlAnalyzer;
import com.fakelinkbot.model.AnalysisResult;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class NlpService {

    private final UrlAnalyzer urlAnalyzer = new UrlAnalyzer();
    private final RiskScorer  riskScorer  = new RiskScorer();

    /** Base URL of the FastAPI scoring service (ml_service/app.py). */
    @org.springframework.beans.factory.annotation.Value("${ml.service.url:http://localhost:8001}")
    private String mlServiceUrl = "http://localhost:8001";

    @org.springframework.beans.factory.annotation.Value("${ml.service.timeout-ms:3000}")
    private int mlTimeoutMs = 3000;

    // ── Main analyze method — uses BOTH engines ──
    public AnalysisResult analyze(String message) {
        try {
            String url = extractUrl(message);

            if (url == null) {
                return buildResult("SAFE", 0, "Java Analyzer", new ArrayList<>());
            }

            // Rule engine result
            StringBuilder reasons = new StringBuilder();
            int ruleScore = urlAnalyzer.analyze(url, reasons);

            // ML engine result
            AnalysisResult mlResult = callMlService(url);

            // Take the HIGHER risk score (safer for user)
            int finalScore    = ruleScore;
            String analyzedBy = "Java Rule Engine (ML check unavailable)";
            boolean mlUsed = mlResult != null;

            if (mlResult != null) {
                if (mlResult.getScore() > ruleScore) {
                    finalScore = mlResult.getScore();
                }
                // Only claim the ML engine when it actually returned a verdict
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

            return buildResult(
                    riskScorer.getLevel(finalScore),
                    finalScore,
                    analyzedBy,
                    reasonList
            );

        } catch (Exception e) {
            e.printStackTrace();
            return buildResult("SAFE", 0, "Java Analyzer", new ArrayList<>());
        }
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