package com.fakelinkbot.controller;

import com.fakelinkbot.service.PhishingFeedService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/blocklist")
public class BlocklistController {

    @Autowired
    private PhishingFeedService feedService;

    @GetMapping("/stats")
    public Map<String, Object> stats() {
        return Map.of(
                "domainCount", feedService.getDomainCount(),
                "lastUpdated", feedService.getLastUpdated() != null
                        ? feedService.getLastUpdated().toString() : "never"
        );
    }
}
