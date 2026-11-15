package com.fakelinkbot.analyzer;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class UrlAnalyzerTest {

    private final UrlAnalyzer analyzer = new UrlAnalyzer();
    private final RiskScorer scorer = new RiskScorer();

    private int score(String url) {
        return analyzer.analyze(url, new StringBuilder());
    }

    @Test
    void googleComIsSafe() {
        assertEquals("SAFE", scorer.getLevel(score("https://google.com")));
    }

    @Test
    void subdomainOfGoogleIsSafe() {
        assertEquals("SAFE", scorer.getLevel(score("https://mail.google.com/inbox")));
    }

    @Test
    void googleAsSubdomainOfEvilTldIsNotSafe() {
        int s = score("http://google.com.evil.tk/login");
        assertNotEquals("SAFE", scorer.getLevel(s));
        assertEquals("DANGEROUS", scorer.getLevel(s));
    }

    @Test
    void trustedNameInQueryStringDoesNotMakeItSafe() {
        assertNotEquals("SAFE", scorer.getLevel(score("http://evil.tk/?u=github.com")));
    }

    @Test
    void numberSubstitutionLookalikeIsDangerous() {
        assertEquals("DANGEROUS", scorer.getLevel(score("http://paypa1-secure-login.xyz")));
    }

    @Test
    void ipAddressHostIsFlagged() {
        StringBuilder reasons = new StringBuilder();
        int s = analyzer.analyze("http://203.0.113.5/login", reasons);
        assertNotEquals("SAFE", scorer.getLevel(s));
        assertTrue(reasons.toString().contains("IP address"));
    }

    @Test
    void urlWithoutSchemeIsParsed() {
        assertEquals("SAFE", scorer.getLevel(score("google.com/search")));
        assertEquals("DANGEROUS", scorer.getLevel(score("google.com.evil.tk/login")));
    }

    @Test
    void brandOnUnrelatedRegisteredDomainIsFlagged() {
        StringBuilder reasons = new StringBuilder();
        analyzer.analyze("https://paypal.account-center.net", reasons);
        assertTrue(reasons.toString().contains("Brand name 'paypal'"));
    }

    @Test
    void hostAndRegisteredDomainExtraction() {
        assertEquals("mail.google.com", UrlAnalyzer.extractHost("https://Mail.Google.com:443/x?y=1"));
        assertEquals("google.com", UrlAnalyzer.registeredDomain("mail.google.com"));
        assertEquals("sbi.co.in", UrlAnalyzer.registeredDomain("www.sbi.co.in"));
        assertEquals("evil.tk", UrlAnalyzer.registeredDomain("google.com.evil.tk"));
    }
}
