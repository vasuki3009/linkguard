package com.fakelinkbot.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class MessageGatekeeperTest {

    private MessageGatekeeper gk;

    @BeforeEach
    void setUp() {
        gk = new MessageGatekeeper();
    }

    @Test
    void duplicateDetected() {
        assertFalse(gk.isDuplicate("msg1"));
        assertTrue(gk.isDuplicate("msg1"));
    }

    @Test
    void rateLimitAfter10() {
        for (int i = 0; i < 10; i++) {
            assertFalse(gk.isRateLimited("user1"), "request " + (i + 1) + " should pass");
        }
        assertTrue(gk.isRateLimited("user1"), "11th request should be rate limited");
    }

    @Test
    void validateUrlAcceptsHttp() {
        assertNull(gk.validateUrl("https://example.com/page"));
        assertNull(gk.validateUrl("http://example.com"));
    }

    @Test
    void validateUrlRejectsTooLong() {
        String longUrl = "https://example.com/" + "a".repeat(2040);
        assertEquals("That doesn't look like a valid URL.", gk.validateUrl(longUrl));
    }

    @Test
    void validateUrlRejectsNonHttp() {
        assertEquals("That doesn't look like a valid URL.", gk.validateUrl("ftp://example.com"));
        assertEquals("That doesn't look like a valid URL.", gk.validateUrl("javascript:alert(1)"));
    }

    @Test
    void validateUrlRejectsControlChars() {
        assertEquals("That doesn't look like a valid URL.", gk.validateUrl("https://example.com/\u0001"));
    }
}
