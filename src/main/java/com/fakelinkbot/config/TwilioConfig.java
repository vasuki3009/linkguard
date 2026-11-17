package com.fakelinkbot.config;

import com.twilio.Twilio;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

@Configuration
public class TwilioConfig {

    @Value("${twilio.account.sid:}")
    private String accountSid;

    @Value("${twilio.auth.token:}")
    private String authToken;

    @PostConstruct
    public void init() {
        if (authToken == null || authToken.isBlank()) {
            System.out.println("⚠️ Twilio credentials not configured — skipping init");
            return;
        }
        Twilio.init(accountSid, authToken);
        System.out.println("✅ Twilio initialized");
    }
}