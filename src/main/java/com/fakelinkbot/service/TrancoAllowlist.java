package com.fakelinkbot.service;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

@Component
public class TrancoAllowlist {

    private static final Logger log = LoggerFactory.getLogger(TrancoAllowlist.class);

    private static final Set<String> MULTI_TENANT_HOSTS = Set.of(
            "github.io", "pages.dev", "vercel.app", "netlify.app", "blogspot.com",
            "herokuapp.com", "azurewebsites.net", "cloudfront.net", "weebly.com",
            "wordpress.com", "wixsite.com", "godaddysites.com"
    );

    private Set<String> domains = Collections.emptySet();

    @PostConstruct
    public void init() {
        Set<String> loaded = new HashSet<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new ClassPathResource("tranco-top-10k.txt").getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim().toLowerCase();
                if (!line.isEmpty()) loaded.add(line);
            }
            this.domains = Collections.unmodifiableSet(loaded);
            log.info("Tranco allowlist loaded: {} domains", domains.size());
        } catch (Exception e) {
            log.error("Failed to load tranco-top-10k.txt: {}", e.getMessage());
        }
    }

    public boolean isTrusted(String registeredDomain) {
        if (registeredDomain == null) return false;
        String rd = registeredDomain.toLowerCase();
        return domains.contains(rd) && !MULTI_TENANT_HOSTS.contains(rd);
    }

    public String rejectReason(String registeredDomain) {
        if (registeredDomain == null) return "null domain";
        String rd = registeredDomain.toLowerCase();
        if (!domains.contains(rd)) return "not in Tranco top-10k list";
        if (MULTI_TENANT_HOSTS.contains(rd)) return "excluded as multi-tenant host";
        return "none (trusted)";
    }

    public int size() {
        return domains.size();
    }
}
