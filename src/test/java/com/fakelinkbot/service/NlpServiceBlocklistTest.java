package com.fakelinkbot.service;

import com.fakelinkbot.model.AnalysisResult;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

class NlpServiceBlocklistTest {

    private NlpService createService(Set<String> blockedDomains) {
        NlpService nlp = new NlpService();
        ReflectionTestUtils.setField(nlp, "mlServiceUrl", "http://localhost:1");
        ReflectionTestUtils.setField(nlp, "mlTimeoutMs", 500);

        // No-op redirect follower
        nlp.setSafeHttpClient(new SafeHttpClient() {
            @Override
            public Result follow(String url) {
                return Result.ok(List.of(url), url);
            }
        });

        // Mock feed service
        PhishingFeedService feed = new PhishingFeedService(null) {
            @Override public void init() {}
            @Override public void refresh() {}
            @Override public boolean isKnownPhishing(String rd) {
                return rd != null && blockedDomains.contains(rd.toLowerCase());
            }
        };
        nlp.setFeedService(feed);

        return nlp;
    }

    @Test
    void blocklistedDomainReturnsDangerous() {
        NlpService nlp = createService(Set.of("evil-phish.xyz"));
        AnalysisResult r = nlp.analyze("https://evil-phish.xyz/login");
        assertEquals("DANGEROUS", r.getLevel());
        assertTrue(r.getReasons().stream().anyMatch(s -> s.contains("phishing feed")));
        assertEquals("Phishing Feed", r.getAnalyzedBy());
    }

    @Test
    void blocklistSkipsMLScoring() {
        NlpService nlp = createService(Set.of("evil-phish.xyz"));
        AnalysisResult r = nlp.analyze("https://evil-phish.xyz/login");
        // ML is not called — no "ML:" reasons
        assertFalse(r.getReasons().stream().anyMatch(s -> s.startsWith("ML:")));
        // No "ML check unavailable" either since we skip ML entirely
        assertFalse(r.getReasons().stream().anyMatch(s -> s.contains("ML check unavailable")));
    }

    @Test
    void nonBlocklistedDomainGetsNormalVerdict() {
        NlpService nlp = createService(Set.of("evil-phish.xyz"));
        AnalysisResult r = nlp.analyze("https://example.com");
        assertNotEquals("Phishing Feed", r.getAnalyzedBy());
    }

    @Test
    void redirectChainCheckedAgainstBlocklist() {
        NlpService nlp = createService(Set.of("evil-phish.xyz"));
        // Redirect chain includes a blocked domain
        nlp.setSafeHttpClient(new SafeHttpClient() {
            @Override
            public Result follow(String url) {
                return Result.ok(
                        List.of(url, "https://evil-phish.xyz/steal"),
                        "https://evil-phish.xyz/steal"
                );
            }
        });
        AnalysisResult r = nlp.analyze("https://bit.ly/abc");
        assertEquals("DANGEROUS", r.getLevel());
        assertTrue(r.getReasons().stream().anyMatch(s -> s.contains("phishing feed")));
    }

    @Test
    void safeVerdictRelabeledToNoRedFlags() {
        NlpService nlp = createService(Set.of());
        AnalysisResult r = nlp.analyze("https://google.com");
        assertEquals("No red flags found", r.getLevel());
    }
}
