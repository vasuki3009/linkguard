package com.fakelinkbot.controller;

import com.fakelinkbot.model.AnalysisResult;
import com.fakelinkbot.service.MessageGatekeeper;
import com.fakelinkbot.service.NlpService;
import com.twilio.security.RequestValidator;
import com.twilio.twiml.MessagingResponse;
import com.twilio.twiml.messaging.Body;
import com.twilio.twiml.messaging.Message;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/whatsapp")
public class WhatsAppController {

    @Autowired
    private NlpService nlpService;

    @Autowired
    private SimpMessagingTemplate messagingTemplate;

    @Autowired
    private MessageGatekeeper gatekeeper;

    @Value("${twilio.auth.token}")
    private String twilioAuthToken;

    @Value("${app.public-base-url:}")
    private String publicBaseUrl;

    @PostMapping(value = "/webhook", produces = "application/xml")
    public ResponseEntity<String> receiveMessage(
            @RequestParam Map<String, String> params,
            HttpServletRequest request
    ) {
        // Twilio signature validation (skip if no public base URL configured)
        if (publicBaseUrl != null && !publicBaseUrl.isBlank()) {
            String signature = request.getHeader("X-Twilio-Signature");
            if (signature == null || signature.isBlank()) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body("");
            }
            RequestValidator validator = new RequestValidator(twilioAuthToken);
            String webhookUrl = publicBaseUrl.replaceAll("/+$", "") + "/api/whatsapp/webhook";
            if (!validator.validate(webhookUrl, params, signature)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body("");
            }
        }

        String messageSid = params.get("MessageSid");
        String messageBody = params.get("Body");
        String from = params.get("From");

        // Dedup by MessageSid
        if (gatekeeper.isDuplicate("twilio:" + messageSid)) {
            return ResponseEntity.ok("");
        }

        // Rate limit
        if (gatekeeper.isRateLimited("twilio:" + from)) {
            return ResponseEntity.ok(twiml("You're sending too many requests. Please wait a minute."));
        }

        try {
            if (messageBody == null || messageBody.trim().isEmpty()) {
                return ResponseEntity.ok(twiml("Please send a link to analyze!"));
            }

            String url = nlpService.extractUrl(messageBody);

            // URL validation
            if (url != null) {
                String err = gatekeeper.validateUrl(url);
                if (err != null) {
                    return ResponseEntity.ok(twiml(err));
                }
            }

            AnalysisResult result = nlpService.analyze(messageBody);

            if (result == null) {
                return ResponseEntity.ok(twiml("Could not analyze. Send a valid URL."));
            }

            // Push to WebSocket
            Map<String, Object> alert = Map.of(
                    "level", result.getLevel(),
                    "score", result.getScore(),
                    "url", url != null ? url : messageBody,
                    "from", from != null ? from : "",
                    "analyzedBy", result.getAnalyzedBy(),
                    "reasons", result.getReasons() != null ? result.getReasons() : List.of()
            );
            messagingTemplate.convertAndSend("/topic/alerts", alert);

            String reply = buildReply(result, url);
            return ResponseEntity.ok(twiml(reply));

        } catch (Exception e) {
            e.printStackTrace();
            return ResponseEntity.ok(twiml("Error analyzing. Please send just the URL."));
        }
    }

    private String twiml(String text) {
        return new MessagingResponse.Builder()
                .message(new Message.Builder()
                        .body(new Body.Builder(text).build())
                        .build())
                .build()
                .toXml();
    }

    private String buildReply(AnalysisResult result, String url) {
        String level = result.getLevel();
        StringBuilder sb = new StringBuilder();
        if ("SAFE".equals(level)) {
            sb.append("Link looks SAFE\n\nURL: ").append(url)
              .append("\nScore: ").append(result.getScore()).append("/100")
              .append("\nEngine: ").append(result.getAnalyzedBy())
              .append("\n\nSafe to open!");
        } else {
            sb.append("DANGEROUS".equals(level) ? "DANGEROUS LINK DETECTED!\n\n" : "SUSPICIOUS LINK\n\n");
            sb.append("URL: ").append(url)
              .append("\nRisk Score: ").append(result.getScore()).append("/100\n\nReasons:\n");
            if (result.getReasons() != null) {
                for (String r : result.getReasons()) sb.append("  - ").append(r).append("\n");
            }
            sb.append("DANGEROUS".equals(level) ? "\nDO NOT CLICK THIS LINK!" : "\nProceed with caution!");
            sb.append("\nEngine: ").append(result.getAnalyzedBy());
        }
        return sb.toString();
    }
}
