package com.fakelinkbot.analyzer;

import java.util.*;

public class UrlAnalyzer {

    private static final List<String> SUSPICIOUS_TLDS = Arrays.asList(
            ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
            ".click", ".link", ".win", ".loan", ".online", ".site"
    );

    private static final List<String> URL_SHORTENERS = Arrays.asList(
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
            "short.link", "tiny.cc", "is.gd", "buff.ly", "cutt.ly",
            "rb.gy", "shorturl.at", "clck.ru", "rebrand.ly"
    );

    private static final List<String> PHISHING_KEYWORDS = Arrays.asList(
            "verify", "login", "signin", "account", "secure", "update",
            "confirm", "suspended", "unlock", "claim", "prize", "free",
            "winner", "gift", "password", "bank", "payment", "urgent",
            "alert", "limited", "offer", "reward", "lucky", "won"
    );

    private static final Set<String> TRUSTED_DOMAINS = new HashSet<>(Arrays.asList(
            "google.com", "youtube.com", "facebook.com", "instagram.com",
            "twitter.com", "linkedin.com", "github.com", "microsoft.com",
            "apple.com", "amazon.com", "wikipedia.org", "stackoverflow.com",
            "whatsapp.com", "telegram.org", "netflix.com", "spotify.com",
            "nios.ac.in", "sbi.co.in", "hdfcbank.com", "icicibank.com",
            "irctc.co.in", "paytm.com", "flipkart.com", "myntra.com"
    ));

    private static final List<String> KNOWN_FAKE_DOMAINS = Arrays.asList(
            "nios-ac.in", "old-nios-ac.in", "nios.gen.in",
            "nios.ac.in-examresult.in", "bholananda.org",
            "sbi-net.in", "sbibank.in", "sbi-online.in",
            "hdfcbank-net.in", "hdfc-netbanking.in",
            "icici-bank.in", "icicinet.in",
            "paytm-mall.in", "paytm-offers.in",
            "amazon-offers.in", "amzon.in",
            "flipkart-sale.in", "flipkart-offers.in",
            "irctc-booking.in", "irctc-railways.in",
            "gov-yojana.in", "pmkisan-gov.in"
    );

    private static final List<String> BRAND_HYPHEN_PATTERNS = Arrays.asList(
            "nios-", "sbi-", "hdfc-", "icici-", "rbi-",
            "irctc-", "paytm-", "amazon-", "flipkart-",
            "google-", "facebook-", "whatsapp-", "instagram-",
            "paypal-", "netflix-", "apple-", "microsoft-",
            // Lookalike / number-substitution brand patterns
            "amaz0n-", "paypa1-", "g00gle-", "fac3book-",
            "amzon-", "amazom-", "arnazon-", "micros0ft-",
            "netfl1x-", "appl3-", "lnstagram-", "linkedln-"
    );

    // Common number-substitution lookalikes for brands
    private static final List<String> NUMBER_SUBSTITUTION_PATTERNS = Arrays.asList(
            "amaz0n", "paypa1", "g00gle", "fac3book",
            "micros0ft", "netfl1x", "appl3", "inst4gram",
            "tw1tter", "lnked1n", "wh4tsapp", "fl1pkart",
            "payt0m", "y0utube", "sp0tify"
    );

    // Brand keyword -> the registered domains (eTLD+1) that legitimately own it
    private static final Map<String, Set<String>> BRAND_REAL_DOMAINS = Map.ofEntries(
            Map.entry("google",    Set.of("google.com", "google.co.in")),
            Map.entry("paypal",    Set.of("paypal.com")),
            Map.entry("amazon",    Set.of("amazon.com", "amazon.in")),
            Map.entry("microsoft", Set.of("microsoft.com")),
            Map.entry("apple",     Set.of("apple.com")),
            Map.entry("facebook",  Set.of("facebook.com")),
            Map.entry("sbi",       Set.of("sbi.co.in")),
            Map.entry("hdfc",      Set.of("hdfcbank.com")),
            Map.entry("hdfcbank",  Set.of("hdfcbank.com")),
            Map.entry("icici",     Set.of("icicibank.com")),
            Map.entry("icicibank", Set.of("icicibank.com"))
    );

    private static final java.util.regex.Pattern IPV4 =
            java.util.regex.Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");

    /** Extracts the lower-cased host from a URL, tolerating a missing scheme. Null if none. */
    public static String extractHost(String url) {
        if (url == null) return null;
        String u = url.trim();
        if (!u.matches("(?i)^[a-z][a-z0-9+.-]*://.*")) u = "http://" + u;
        try {
            String host = java.net.URI.create(u).getHost();
            if (host != null) return stripDots(host.toLowerCase());
        } catch (IllegalArgumentException ignored) {
            // fall through to manual parsing
        }
        String rest = u.substring(u.indexOf("://") + 3);
        int end = rest.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int i = rest.indexOf(c);
            if (i >= 0 && i < end) end = i;
        }
        String auth = rest.substring(0, end);
        int at = auth.lastIndexOf('@');
        if (at >= 0) auth = auth.substring(at + 1);
        int colon = auth.lastIndexOf(':');
        if (colon >= 0) auth = auth.substring(0, colon);
        auth = stripDots(auth.toLowerCase());
        return auth.isEmpty() ? null : auth;
    }

    private static String stripDots(String h) {
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        return h;
    }

    /** Registered domain (eTLD+1) of a host, or the host itself if it has no public suffix. */
    public static String registeredDomain(String host) {
        try {
            return com.google.common.net.InternetDomainName.from(host).topPrivateDomain().toString();
        } catch (IllegalArgumentException | IllegalStateException e) {
            return host;
        }
    }

    private static boolean hostIs(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
    }

    public int analyze(String url, StringBuilder reasons) {
        int score = 0;
        String lowerUrl = url.toLowerCase();
        String host = extractHost(url);
        boolean isIp = host != null && IPV4.matcher(host).matches();
        String registered = (host == null || isIp) ? host : registeredDomain(host);

        // 1. Trusted domains: compare the REGISTERED domain, never a substring
        if (registered != null && !isIp && TRUSTED_DOMAINS.contains(registered)) return 0;

        // 2. Known fake domains: host must be the fake domain or a subdomain of it
        if (host != null) {
            for (String fake : KNOWN_FAKE_DOMAINS) {
                if (hostIs(host, fake)) {
                    reasons.append("Known fake/phishing domain detected\n");
                    reasons.append("Officially reported by organization\n");
                    return 90;
                }
            }
        }

        // 2b. Brand name in hostname but registered domain is not the brand's real domain
        if (host != null && !isIp) {
            Set<String> tokens = new HashSet<>(Arrays.asList(host.split("[.\\-]")));
            for (Map.Entry<String, Set<String>> b : BRAND_REAL_DOMAINS.entrySet()) {
                if (tokens.contains(b.getKey()) && !b.getValue().contains(registered)) {
                    score += 70;
                    reasons.append("Brand name '").append(b.getKey())
                           .append("' used on unrelated domain ").append(registered).append("\n");
                    break;
                }
            }
        }

        // 3. Number substitution (check BEFORE brand-hyphen so score stacks correctly)
        boolean numberSubFound = false;
        for (String pattern : NUMBER_SUBSTITUTION_PATTERNS) {
            if (lowerUrl.contains(pattern)) {
                if (!numberSubFound) {
                    score += 60;
                    reasons.append("Number substitution detected (e.g. 0 instead of o)\n");
                    reasons.append("Classic phishing impersonation technique\n");
                    numberSubFound = true;
                }
            }
        }

        // 4. Brand hyphen typosquatting
        for (String pattern : BRAND_HYPHEN_PATTERNS) {
            if (lowerUrl.contains(pattern)) {
                score += 50;
                reasons.append("Brand impersonation detected\n");
                reasons.append("Possible typosquatting attack\n");
                break;
            }
        }

        // 5. URL shorteners (host match)
        if (host != null) {
            for (String shortener : URL_SHORTENERS) {
                if (hostIs(host, shortener)) {
                    score += 40;
                    reasons.append("URL shortener detected: ").append(shortener).append("\n");
                    reasons.append("Cannot verify final destination\n");
                    break;
                }
            }
        }

        // 6. Suspicious TLD (host suffix)
        if (host != null && !isIp) {
            for (String tld : SUSPICIOUS_TLDS) {
                if (host.endsWith(tld)) {
                    score += 35;
                    reasons.append("Suspicious TLD: ").append(tld).append("\n");
                    break;
                }
            }
        }

        // 7. Phishing keywords
        int kwCount = 0;
        for (String kw : PHISHING_KEYWORDS) {
            if (lowerUrl.contains(kw) && kwCount < 2) {
                score += 15;
                kwCount++;
                reasons.append("Phishing keyword: ").append(kw).append("\n");
            }
        }

        // 8. IP address used instead of domain
        if (isIp) {
            score += 30;
            reasons.append("IP address used instead of domain\n");
        }

        return Math.min(score, 100);
    }
}
