package com.fakelinkbot.controller;

import com.fakelinkbot.service.MessageGatekeeper;
import com.fakelinkbot.service.NlpService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.TreeMap;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(WhatsAppController.class)
@TestPropertySource(properties = {
        "twilio.auth.token=test-auth-token",
        "app.public-base-url=https://example.ngrok.io",
        "telegram.bot.token=dummy",
        "telegram.bot.username=dummy",
        "telegram.webhook.secret="
})
class WhatsAppControllerTest {

    @Autowired
    private MockMvc mvc;

    @MockBean
    private NlpService nlpService;

    @MockBean
    private SimpMessagingTemplate messagingTemplate;

    @MockBean
    private MessageGatekeeper gatekeeper;

    private static final String AUTH_TOKEN = "test-auth-token";
    private static final String WEBHOOK_URL = "https://example.ngrok.io/api/whatsapp/webhook";

    private String validSignature(Map<String, String> params) {
        // Twilio signature = Base64(HMAC-SHA1(authToken, url + sorted param key-value pairs))
        StringBuilder data = new StringBuilder(WEBHOOK_URL);
        new TreeMap<>(params).forEach((k, v) -> data.append(k).append(v));
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(AUTH_TOKEN.getBytes(StandardCharsets.UTF_8), "HmacSHA1"));
            return Base64.getEncoder().encodeToString(mac.doFinal(data.toString().getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private Map<String, String> baseParams() {
        Map<String, String> p = new TreeMap<>();
        p.put("Body", "https://example.com");
        p.put("From", "whatsapp:+1234567890");
        p.put("MessageSid", "SM123");
        return p;
    }

    @Test
    void validSignatureAccepted() throws Exception {
        Map<String, String> params = baseParams();
        String sig = validSignature(params);

        com.fakelinkbot.model.AnalysisResult result = new com.fakelinkbot.model.AnalysisResult();
        result.setLevel("SAFE");
        result.setScore(10);
        result.setAnalyzedBy("test");
        result.setReasons(java.util.List.of());
        org.mockito.Mockito.when(nlpService.analyze(org.mockito.ArgumentMatchers.any())).thenReturn(result);
        org.mockito.Mockito.when(nlpService.extractUrl(org.mockito.ArgumentMatchers.any())).thenReturn("https://example.com");

        mvc.perform(post("/api/whatsapp/webhook")
                        .header("X-Twilio-Signature", sig)
                        .param("Body", params.get("Body"))
                        .param("From", params.get("From"))
                        .param("MessageSid", params.get("MessageSid")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("No red flags found")));
    }

    @Test
    void wrongSignatureReturns403() throws Exception {
        mvc.perform(post("/api/whatsapp/webhook")
                        .header("X-Twilio-Signature", "bad-signature")
                        .param("Body", "https://example.com")
                        .param("From", "whatsapp:+1234567890")
                        .param("MessageSid", "SM456"))
                .andExpect(status().isForbidden());
    }

    @Test
    void missingSignatureReturns403() throws Exception {
        mvc.perform(post("/api/whatsapp/webhook")
                        .param("Body", "https://example.com")
                        .param("From", "whatsapp:+1234567890")
                        .param("MessageSid", "SM789"))
                .andExpect(status().isForbidden());
    }

    @Test
    void duplicateMessageSidDropped() throws Exception {
        Map<String, String> params = baseParams();
        params.put("MessageSid", "SM_DUP");
        String sig = validSignature(params);

        org.mockito.Mockito.when(gatekeeper.isDuplicate("twilio:SM_DUP"))
                .thenReturn(true);

        mvc.perform(post("/api/whatsapp/webhook")
                        .header("X-Twilio-Signature", sig)
                        .param("Body", params.get("Body"))
                        .param("From", params.get("From"))
                        .param("MessageSid", "SM_DUP"))
                .andExpect(status().isOk())
                .andExpect(content().string(""));

        org.mockito.Mockito.verify(nlpService, org.mockito.Mockito.never()).analyze(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void rateLimitReply() throws Exception {
        Map<String, String> params = baseParams();
        String sig = validSignature(params);

        org.mockito.Mockito.when(gatekeeper.isRateLimited("twilio:whatsapp:+1234567890"))
                .thenReturn(true);

        mvc.perform(post("/api/whatsapp/webhook")
                        .header("X-Twilio-Signature", sig)
                        .param("Body", params.get("Body"))
                        .param("From", params.get("From"))
                        .param("MessageSid", params.get("MessageSid")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("too many requests")));
    }

    @Test
    void scriptTagEscapedInReply() throws Exception {
        Map<String, String> params = baseParams();
        params.put("Body", "<script>alert(1)</script>");
        String sig = validSignature(params);

        com.fakelinkbot.model.AnalysisResult result = new com.fakelinkbot.model.AnalysisResult();
        result.setLevel("SAFE");
        result.setScore(0);
        result.setAnalyzedBy("test");
        result.setReasons(java.util.List.of());
        org.mockito.Mockito.when(nlpService.analyze(org.mockito.ArgumentMatchers.any())).thenReturn(result);
        org.mockito.Mockito.when(nlpService.extractUrl(org.mockito.ArgumentMatchers.any())).thenReturn(null);

        mvc.perform(post("/api/whatsapp/webhook")
                        .header("X-Twilio-Signature", sig)
                        .param("Body", params.get("Body"))
                        .param("From", params.get("From"))
                        .param("MessageSid", params.get("MessageSid")))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("<script>"))));
    }

    @Test
    void urlOver2048GetsInvalidReply() throws Exception {
        String longUrl = "https://example.com/" + "a".repeat(2040);
        Map<String, String> params = baseParams();
        params.put("Body", longUrl);
        String sig = validSignature(params);

        org.mockito.Mockito.when(nlpService.extractUrl(org.mockito.ArgumentMatchers.any())).thenReturn(longUrl);
        org.mockito.Mockito.when(gatekeeper.validateUrl(longUrl))
                .thenReturn("That doesn't look like a valid URL.");

        mvc.perform(post("/api/whatsapp/webhook")
                        .header("X-Twilio-Signature", sig)
                        .param("Body", params.get("Body"))
                        .param("From", params.get("From"))
                        .param("MessageSid", params.get("MessageSid")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("doesn't look like a valid URL")));
    }
}
