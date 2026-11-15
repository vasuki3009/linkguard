package com.fakelinkbot.controller;

import com.fakelinkbot.service.MessageGatekeeper;
import com.fakelinkbot.service.NlpService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(TelegramController.class)
@TestPropertySource(properties = {
        "telegram.bot.token=dummy-token",
        "telegram.bot.username=dummy",
        "telegram.webhook.secret=my-secret-token",
        "twilio.account.sid=dummy",
        "twilio.auth.token=dummy",
        "app.public-base-url="
})
class TelegramControllerTest {

    @Autowired
    private MockMvc mvc;

    @MockBean
    private NlpService nlpService;

    @MockBean
    private MessageGatekeeper gatekeeper;

    @MockBean
    private SimpMessagingTemplate messagingTemplate;

    private static final String BODY = """
            {"update_id":1001,"message":{"message_id":1,"chat":{"id":42},"text":"https://example.com"}}""";

    @Test
    void validSecretAccepted() throws Exception {
        com.fakelinkbot.model.AnalysisResult result = new com.fakelinkbot.model.AnalysisResult();
        result.setLevel("SAFE");
        result.setScore(0);
        result.setAnalyzedBy("test");
        result.setReasons(java.util.List.of());
        org.mockito.Mockito.when(nlpService.analyze(org.mockito.ArgumentMatchers.any())).thenReturn(result);

        mvc.perform(post("/api/telegram/webhook")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("X-Telegram-Bot-Api-Secret-Token", "my-secret-token")
                        .content(BODY))
                .andExpect(status().isOk());
    }

    @Test
    void wrongSecretReturns403() throws Exception {
        mvc.perform(post("/api/telegram/webhook")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("X-Telegram-Bot-Api-Secret-Token", "wrong")
                        .content(BODY))
                .andExpect(status().isForbidden());
    }

    @Test
    void missingSecretReturns403() throws Exception {
        mvc.perform(post("/api/telegram/webhook")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY))
                .andExpect(status().isForbidden());
    }
}
