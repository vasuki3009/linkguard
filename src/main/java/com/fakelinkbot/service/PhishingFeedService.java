package com.fakelinkbot.service;

import com.fakelinkbot.analyzer.UrlAnalyzer;
import jakarta.annotation.PostConstruct;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class PhishingFeedService {

    private static final String OPENPHISH_URL = "https://openphish.com/feed.txt";
    private static final String PHISHINGDB_URL =
            "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt";
    private static final Duration TIMEOUT = Duration.ofSeconds(30);

    private final Set<String> domains = ConcurrentHashMap.newKeySet();
    private volatile Instant lastUpdated;
    private final HttpClient httpClient;

    public PhishingFeedService() {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    PhishingFeedService(HttpClient httpClient) {
        this.httpClient = httpClient;
    }

    @PostConstruct
    public void init() {
        refresh();
    }

    @Scheduled(fixedRate = 6 * 60 * 60 * 1000)
    public void refresh() {
        Set<String> fresh = new HashSet<>();
        boolean anySuccess = false;

        anySuccess |= loadFeed(OPENPHISH_URL, fresh);
        anySuccess |= loadFeed(PHISHINGDB_URL, fresh);

        if (anySuccess && !fresh.isEmpty()) {
            domains.clear();
            domains.addAll(fresh);
            lastUpdated = Instant.now();
            System.out.println("Phishing feed refreshed: " + domains.size() + " domains");
        }
    }

    private boolean loadFeed(String url, Set<String> target) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(TIMEOUT)
                    .GET()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                System.out.println("WARNING: Feed returned HTTP " + resp.statusCode() + ": " + url);
                return false;
            }
            int count = 0;
            for (String line : resp.body().split("\n")) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                String host = UrlAnalyzer.extractHost(line);
                if (host != null) {
                    String rd = UrlAnalyzer.registeredDomain(host);
                    target.add(rd);
                    count++;
                }
            }
            System.out.println("Feed loaded: " + url + " -> " + count + " URLs, " + target.size() + " domains so far");
            return true;
        } catch (Exception e) {
            System.out.println("WARNING: Failed to load feed " + url + ": " + e.getMessage());
            return false;
        }
    }

    public boolean isKnownPhishing(String registeredDomain) {
        if (registeredDomain == null) return false;
        return domains.contains(registeredDomain.toLowerCase());
    }

    public int getDomainCount() {
        return domains.size();
    }

    public Instant getLastUpdated() {
        return lastUpdated;
    }
}
