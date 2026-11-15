package com.fakelinkbot.service;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

@Service
public class MessageGatekeeper {

    private static final int MAX_URL_LENGTH = 2048;
    private static final int RATE_LIMIT = 10;

    private final Cache<String, Boolean> dedup = Caffeine.newBuilder()
            .expireAfterWrite(Duration.ofMinutes(10))
            .maximumSize(50_000)
            .build();

    private final Cache<String, AtomicInteger> rateLimits = Caffeine.newBuilder()
            .expireAfterWrite(Duration.ofMinutes(1))
            .maximumSize(50_000)
            .build();

    public boolean isDuplicate(String messageId) {
        if (messageId == null) return false;
        return dedup.asMap().putIfAbsent(messageId, Boolean.TRUE) != null;
    }

    public boolean isRateLimited(String userId) {
        if (userId == null) return false;
        AtomicInteger counter = rateLimits.asMap()
                .computeIfAbsent(userId, k -> new AtomicInteger(0));
        return counter.incrementAndGet() > RATE_LIMIT;
    }

    public String validateUrl(String url) {
        if (url == null) return null;
        if (url.length() > MAX_URL_LENGTH) return "That doesn't look like a valid URL.";
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c < 0x20 && c != '\t') return "That doesn't look like a valid URL.";
        }
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme();
            if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
                return "That doesn't look like a valid URL.";
            }
        } catch (IllegalArgumentException e) {
            return "That doesn't look like a valid URL.";
        }
        return null;
    }
}
