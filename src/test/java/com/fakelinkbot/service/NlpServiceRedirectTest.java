package com.fakelinkbot.service;

import com.fakelinkbot.model.AnalysisResult;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class NlpServiceRedirectTest {

    @Test
    void redirectToPhishySiteGetsWorseScore() {
        NlpService nlp = new NlpService();
        // ML service unavailable — scores come from the rule engine only
        ReflectionTestUtils.setField(nlp, "mlServiceUrl", "http://localhost:1");
        ReflectionTestUtils.setField(nlp, "mlTimeoutMs", 500);

        // Fake SafeHttpClient that simulates google.com.evil.tk -> paypa1-secure-login.xyz
        SafeHttpClient fake = new SafeHttpClient() {
            @Override
            public Result follow(String url) {
                return Result.ok(
                        List.of(url, "http://paypa1-secure-login.xyz/verify?id=88"),
                        "http://paypa1-secure-login.xyz/verify?id=88"
                );
            }
        };
        nlp.setSafeHttpClient(fake);

        // Score the original URL (a known-risky domain) that redirects to another phish
        AnalysisResult result = nlp.analyze("http://google.com.evil.tk/login");

        // The final URL has brand mismatch (paypa1), so the score should be high
        assertTrue(result.getScore() >= 35,
                "Expected at least SUSPICIOUS, got score=" + result.getScore());
        assertNotEquals("SAFE", result.getLevel(),
                "Expected not SAFE, got " + result.getLevel());

        // The chain should appear in reasons
        boolean hasChain = result.getReasons().stream()
                .anyMatch(r -> r.contains("Redirect chain") && r.contains("paypa1"));
        assertTrue(hasChain, "Expected redirect chain in reasons: " + result.getReasons());
    }

    @Test
    void rejectedChainBumpsToSuspicious() {
        NlpService nlp = new NlpService();
        ReflectionTestUtils.setField(nlp, "mlServiceUrl", "http://localhost:1");
        ReflectionTestUtils.setField(nlp, "mlTimeoutMs", 500);

        SafeHttpClient fake = new SafeHttpClient() {
            @Override
            public Result follow(String url) {
                return Result.rejected(
                        List.of(url, "http://169.254.169.254/latest/meta-data/"),
                        "http://169.254.169.254/latest/meta-data/",
                        "Resolved to a private address"
                );
            }
        };
        nlp.setSafeHttpClient(fake);

        AnalysisResult result = nlp.analyze("https://example.com");
        assertTrue(result.getScore() >= 35, "Rejected chain should bump to SUSPICIOUS");
        boolean hasBlocked = result.getReasons().stream()
                .anyMatch(r -> r.contains("Redirect chain blocked"));
        assertTrue(hasBlocked, "Expected blocked reason: " + result.getReasons());
    }
}
