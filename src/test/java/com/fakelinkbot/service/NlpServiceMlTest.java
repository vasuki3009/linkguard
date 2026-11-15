package com.fakelinkbot.service;

import static org.junit.jupiter.api.Assertions.*;

import com.fakelinkbot.model.AnalysisResult;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/** NlpService against a mocked ML scoring server (JDK HttpServer). */
class NlpServiceMlTest {

    private static final String MSG = "check http://example.org/page";

    private HttpServer server;
    private NlpService service;
    private final AtomicReference<String> seenMethod = new AtomicReference<>();
    private final AtomicReference<String> seenPath = new AtomicReference<>();
    private final AtomicReference<String> seenBody = new AtomicReference<>();

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        service = new NlpService();
        ReflectionTestUtils.setField(service, "mlServiceUrl", "http://127.0.0.1:" + server.getAddress().getPort());
        ReflectionTestUtils.setField(service, "mlTimeoutMs", 400);
        // Inject a no-op SafeHttpClient so tests don't make real HTTP calls for redirects
        service.setSafeHttpClient(new SafeHttpClient() {
            @Override
            public Result follow(String url) {
                return Result.ok(java.util.List.of(url), url);
            }
        });
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private void respond(int status, String body, long delayMs) {
        server.createContext("/v1/score", ex -> {
            seenMethod.set(ex.getRequestMethod());
            seenPath.set(ex.getRequestURI().getPath());
            seenBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            try {
                Thread.sleep(delayMs);
            } catch (InterruptedException ignored) {
                // test is shutting down
            }
            byte[] out = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            try {
                ex.sendResponseHeaders(status, out.length);
                ex.getResponseBody().write(out);
            } catch (IOException ignored) {
                // client already gave up (timeout test)
            } finally {
                ex.close();
            }
        });
        server.start();
    }

    @Test
    void ok200UsesMlVerdictAndSendsPostJson() {
        respond(200, "{\"score\":0.93,\"tier\":\"DANGEROUS\",\"model_version\":\"v2\","
                + "\"top_reasons\":[\"the domain ends in a risky TLD\"]}", 0);

        AnalysisResult r = service.analyze(MSG);

        assertEquals("POST", seenMethod.get());
        assertEquals("/v1/score", seenPath.get());
        assertTrue(seenBody.get().contains("\"url\":\"http://example.org/page\""), seenBody.get());
        assertEquals("DANGEROUS", r.getLevel());
        assertTrue(r.getScore() >= 70);
        assertEquals("Java + Python ML", r.getAnalyzedBy());
        assertTrue(r.getReasons().contains("ML: the domain ends in a risky TLD"), r.getReasons().toString());
    }

    @Test
    void ok200SafeTierKeepsRuleVerdictConsistent() {
        respond(200, "{\"score\":0.01,\"tier\":\"SAFE\",\"model_version\":\"v2\",\"top_reasons\":[]}", 0);
        AnalysisResult r = service.analyze(MSG);
        assertEquals("No red flags found", r.getLevel());
        assertEquals("Java + Python ML", r.getAnalyzedBy());
    }

    @Test
    void status503MeansMlUnavailable() {
        respond(503, "{\"error\":\"model_unavailable\",\"detail\":\"x\"}", 0);

        AnalysisResult r = service.analyze(MSG);

        assertNull(service.callMlService("http://example.org/page"));
        assertFalse(r.getAnalyzedBy().contains("Python ML"), r.getAnalyzedBy());
        assertTrue(r.getAnalyzedBy().contains("ML check unavailable"));
        assertTrue(r.getReasons().stream().anyMatch(s -> s.contains("ML check unavailable")));
    }

    @Test
    void timeoutMeansMlUnavailable() {
        respond(200, "{\"score\":0.99,\"tier\":\"DANGEROUS\",\"top_reasons\":[]}", 1500);

        long t0 = System.nanoTime();
        AnalysisResult r = service.analyze(MSG);
        long ms = (System.nanoTime() - t0) / 1_000_000;

        assertTrue(ms < 1400, "should give up after the 400 ms timeout, took " + ms);
        assertTrue(r.getAnalyzedBy().contains("ML check unavailable"));
        assertNotEquals("DANGEROUS", r.getLevel());
    }

    @Test
    void connectionRefusedMeansMlUnavailable() {
        ReflectionTestUtils.setField(service, "mlServiceUrl", "http://127.0.0.1:1");
        AnalysisResult r = service.analyze(MSG);
        assertTrue(r.getAnalyzedBy().contains("ML check unavailable"));
    }

    @Test
    void malformedBodyMeansMlUnavailable() {
        respond(200, "{\"unexpected\":true}", 0);
        assertNull(service.callMlService("http://example.org/page"));
    }

    @Test
    void tierScoreStaysInsideRiskScorerBands() {
        assertEquals(70, NlpService.tierScore("DANGEROUS", 0.3));
        assertEquals(35, NlpService.tierScore("SUSPICIOUS", 0.01));
        assertEquals(69, NlpService.tierScore("SUSPICIOUS", 0.99));
        assertEquals(34, NlpService.tierScore("SAFE", 0.9));
    }
}
