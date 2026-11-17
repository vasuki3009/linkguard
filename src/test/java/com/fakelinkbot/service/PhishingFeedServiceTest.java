package com.fakelinkbot.service;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;

class PhishingFeedServiceTest {

    private static HttpServer server;
    private static int port;

    private static final String FEED_BODY =
            "https://paypa1-secure-login.xyz/verify?id=88\n"
            + "https://evil-bank.tk/login\n"
            + "http://nios-ac.in/result\n"
            + "# comment line\n"
            + "\n"
            + "https://another-phish.ml/claim\n";

    private static final String FEED_WITH_ALLOWLISTED =
            "https://google.com/phish\n"
            + "https://evil-bank.tk/login\n"
            + "https://facebook.com/fake\n"
            + "https://real-phish.xyz/steal\n";

    @BeforeAll
    static void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        port = server.getAddress().getPort();

        server.createContext("/feed.txt", ex -> {
            byte[] body = FEED_BODY.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.getResponseBody().close();
        });

        server.createContext("/feed-allowlist.txt", ex -> {
            byte[] body = FEED_WITH_ALLOWLISTED.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.getResponseBody().close();
        });

        server.createContext("/empty", ex -> {
            ex.sendResponseHeaders(200, 0);
            ex.getResponseBody().close();
        });

        server.createContext("/error", ex -> {
            ex.sendResponseHeaders(503, -1);
            ex.close();
        });

        server.start();
    }

    @AfterAll
    static void stopServer() {
        server.stop(0);
    }

    private PhishingFeedService createService(String path1, String path2) {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .build();
        PhishingFeedService svc = new PhishingFeedService(client);
        // Use reflection to override the feed URLs
        try {
            java.lang.reflect.Field f1 = PhishingFeedService.class.getDeclaredField("OPENPHISH_URL");
            java.lang.reflect.Field f2 = PhishingFeedService.class.getDeclaredField("PHISHINGDB_URL");
            // Can't set static final easily; instead, use the loadFeed method directly via refresh override
        } catch (Exception ignored) {}
        return svc;
    }

    @Test
    void successfulFeedLoad() throws Exception {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        PhishingFeedService svc = new PhishingFeedService(client);

        // Call loadFeed directly via reflection
        java.lang.reflect.Method m = PhishingFeedService.class.getDeclaredMethod("loadFeed", String.class, java.util.Set.class);
        m.setAccessible(true);
        java.util.Set<String> domains = new java.util.HashSet<>();
        boolean ok = (boolean) m.invoke(svc, "http://127.0.0.1:" + port + "/feed.txt", domains);

        assertTrue(ok);
        assertTrue(domains.contains("paypa1-secure-login.xyz"));
        assertTrue(domains.contains("evil-bank.tk"));
        assertTrue(domains.contains("nios-ac.in"));
        assertTrue(domains.contains("another-phish.ml"));
        assertEquals(4, domains.size());
    }

    @Test
    void failedFeedKeepsPreviousData() throws Exception {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        PhishingFeedService svc = new PhishingFeedService(client);

        // First load some data
        java.lang.reflect.Method m = PhishingFeedService.class.getDeclaredMethod("loadFeed", String.class, java.util.Set.class);
        m.setAccessible(true);
        java.util.Set<String> domains = new java.util.HashSet<>();
        m.invoke(svc, "http://127.0.0.1:" + port + "/feed.txt", domains);

        // Now try with error URL
        java.util.Set<String> empty = new java.util.HashSet<>();
        boolean ok = (boolean) m.invoke(svc, "http://127.0.0.1:" + port + "/error", empty);

        assertFalse(ok);
        assertTrue(empty.isEmpty());
        // Original domains unaffected
        assertEquals(4, domains.size());
    }

    @Test
    void isKnownPhishingWorks() throws Exception {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        PhishingFeedService svc = new PhishingFeedService(client);

        java.lang.reflect.Method lf = PhishingFeedService.class.getDeclaredMethod("loadFeed", String.class, java.util.Set.class);
        lf.setAccessible(true);
        java.util.Set<String> domains = new java.util.HashSet<>();
        lf.invoke(svc, "http://127.0.0.1:" + port + "/feed.txt", domains);

        // Simulate what refresh() does
        java.lang.reflect.Field df = PhishingFeedService.class.getDeclaredField("domains");
        df.setAccessible(true);
        @SuppressWarnings("unchecked")
        java.util.Set<String> live = (java.util.Set<String>) df.get(svc);
        live.addAll(domains);

        assertTrue(svc.isKnownPhishing("paypa1-secure-login.xyz"));
        assertTrue(svc.isKnownPhishing("evil-bank.tk"));
        assertFalse(svc.isKnownPhishing("google.com"));
        assertFalse(svc.isKnownPhishing(null));
    }

    @Test
    void allowlistedDomainsAreSkipped() throws Exception {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        PhishingFeedService svc = new PhishingFeedService(client);

        java.lang.reflect.Method m = PhishingFeedService.class.getDeclaredMethod("loadFeed", String.class, java.util.Set.class);
        m.setAccessible(true);
        java.util.Set<String> domains = new java.util.HashSet<>();
        boolean ok = (boolean) m.invoke(svc, "http://127.0.0.1:" + port + "/feed-allowlist.txt", domains);

        assertTrue(ok);
        assertTrue(domains.contains("evil-bank.tk"));
        assertTrue(domains.contains("real-phish.xyz"));
        assertFalse(domains.contains("google.com"), "google.com should be allowlisted");
        assertFalse(domains.contains("facebook.com"), "facebook.com should be allowlisted");
        assertEquals(2, domains.size());
    }

    @Test
    void statsEndpoint() throws Exception {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        PhishingFeedService svc = new PhishingFeedService(client);

        assertEquals(0, svc.getDomainCount());
        assertNull(svc.getLastUpdated());
    }
}
