package com.fakelinkbot.controller;

import com.fakelinkbot.model.AnalysisResult;
import com.fakelinkbot.service.MessageGatekeeper;
import com.fakelinkbot.service.NlpService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/telegram")
public class TelegramController {

    @Autowired
    private NlpService nlpService;

    @Autowired
    private MessageGatekeeper gatekeeper;

    @Value("${telegram.bot.token}")
    private String botToken;

    @Value("${telegram.webhook.secret:}")
    private String webhookSecret;

    @PostMapping("/webhook")
    public ResponseEntity<String> receiveMessage(
            @RequestBody Map<String, Object> update,
            @RequestHeader(value = "X-Telegram-Bot-Api-Secret-Token", required = false) String secretHeader
    ) {
        // Webhook secret validation (skip if not configured)
        if (webhookSecret != null && !webhookSecret.isBlank()) {
            if (secretHeader == null || secretHeader.isBlank()) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body("");
            }
            if (!constantTimeEquals(webhookSecret, secretHeader)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body("");
            }
        }

        try {
            Map message = (Map) update.get("message");
            if (message == null) return ResponseEntity.ok("No message");

            // Dedup by update_id
            Object updateId = update.get("update_id");
            if (updateId != null && gatekeeper.isDuplicate("tg:msg:" + updateId)) {
                return ResponseEntity.ok("");
            }

            String text = (String) message.get("text");
            Map chat = (Map) message.get("chat");
            Object chatId = chat.get("id");

            // Rate limit by chat id
            if (gatekeeper.isRateLimited("tg:" + chatId)) {
                sendMessage(chatId, "You're sending too many requests. Please wait a minute.");
                return ResponseEntity.ok("OK");
            }

            String url = extractUrl(text);

            // URL validation
            if (url != null && !url.equals(text)) {
                String err = gatekeeper.validateUrl(url);
                if (err != null) {
                    sendMessage(chatId, err);
                    return ResponseEntity.ok("OK");
                }
            }

            AnalysisResult nlpResult = nlpService.analyze(text);
            List<String> reasons = nlpResult.getReasons();

            String level = nlpResult.getLevel();
            boolean noRedFlags = level != null && level.contains("No red flags");
            boolean dangerous = "DANGEROUS".equals(level);

            String header;
            if (noRedFlags) {
                header = "NO RED FLAGS FOUND";
            } else if (dangerous) {
                header = "DANGEROUS LINK DETECTED";
            } else {
                header = "SUSPICIOUS LINK";
            }

            StringBuilder reply = new StringBuilder();
            reply.append(header).append("\n\n");
            reply.append("URL: ").append(url).append("\n");
            reply.append("Verdict: ").append(level).append("\n");
            reply.append("Risk score: ").append(nlpResult.getScore()).append("/100\n");
            reply.append("Engine: ").append(nlpResult.getAnalyzedBy()).append("\n\n");

            if (!reasons.isEmpty()) {
                reply.append("Reasons:\n");
                for (String r : reasons) {
                    reply.append("- ").append(r).append("\n");
                }
                reply.append("\n");
            }

            if (noRedFlags) {
                reply.append("This link appears safe.");
            } else if (dangerous) {
                reply.append("Do NOT click this link!");
            } else {
                reply.append("Proceed with caution!");
            }

            sendMessage(chatId, reply.toString());
            return ResponseEntity.ok("OK");

        } catch (Exception e) {
            e.printStackTrace();
            return ResponseEntity.ok("Error");
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        byte[] ab = a.getBytes(StandardCharsets.UTF_8);
        byte[] bb = b.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(ab, bb);
    }

    private void sendMessage(Object chatId, String text) {
        RestTemplate restTemplate = new RestTemplate();
        String url = "https://api.telegram.org/bot" + botToken + "/sendMessage";
        Map<String, Object> body = Map.of("chat_id", chatId, "text", text);
        restTemplate.postForEntity(url, body, String.class);
    }

    private String extractUrl(String message) {
        if (message == null) return message;
        String[] words = message.split("\\s+");
        for (String word : words) {
            if (word.startsWith("http://") || word.startsWith("https://")) {
                return word;
            }
        }
        return message;
    }
}

