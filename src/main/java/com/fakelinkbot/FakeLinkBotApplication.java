package com.fakelinkbot;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class FakeLinkBotApplication {
    public static void main(String[] args) {
        System.out.println("==========================================");
        System.out.println("   Fake Link Detection Bot — Starting    ");
        System.out.println("   Java 80% + Python ML 20%              ");
        System.out.println("==========================================");
        SpringApplication.run(FakeLinkBotApplication.class, args);
    }
}
