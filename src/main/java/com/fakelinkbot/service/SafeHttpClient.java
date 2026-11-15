package com.fakelinkbot.service;

import java.io.IOException;
import java.net.*;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

public class SafeHttpClient {

    private static final int MAX_HOPS = 5;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(3);
    private static final int MAX_BODY = 512 * 1024;

    private final HttpClient client;

    public SafeHttpClient() {
        this.client = HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public SafeHttpClient(HttpClient client) {
        this.client = client;
    }

    public Result follow(String startUrl) {
        List<String> chain = new ArrayList<>();
        chain.add(startUrl);
        String current = startUrl;

        for (int hop = 0; hop < MAX_HOPS; hop++) {
            URI uri;
            try {
                uri = URI.create(current);
            } catch (IllegalArgumentException e) {
                return Result.rejected(chain, current, "Invalid URL: " + current);
            }

            String scheme = uri.getScheme();
            if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
                return Result.rejected(chain, current, "Non-HTTP scheme: " + scheme);
            }

            String host = uri.getHost();
            if (host == null) {
                return Result.rejected(chain, current, "No host in URL");
            }

            // DNS resolution + private IP check
            InetAddress resolved;
            try {
                resolved = resolveAndValidate(host);
            } catch (SecurityException e) {
                return Result.rejected(chain, current, e.getMessage());
            } catch (UnknownHostException e) {
                return Result.rejected(chain, current, "DNS resolution failed: " + host);
            }

            // Build request to the resolved IP with Host header
            URI ipUri = buildIpUri(uri, resolved);
            HttpRequest request;
            try {
                request = HttpRequest.newBuilder()
                        .uri(ipUri)
                        .header("Host", hostHeader(uri))
                        .timeout(READ_TIMEOUT)
                        .method("GET", HttpRequest.BodyPublishers.noBody())
                        .build();
            } catch (Exception e) {
                return Result.rejected(chain, current, "Failed to build request: " + e.getMessage());
            }

            HttpResponse<String> response;
            try {
                response = client.send(request, HttpResponse.BodyHandlers.ofString());
            } catch (IOException e) {
                return Result.rejected(chain, current, "Connection failed: " + e.getMessage());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return Result.rejected(chain, current, "Interrupted");
            }

            int status = response.statusCode();
            if (status >= 300 && status < 400) {
                String location = response.headers().firstValue("Location").orElse(null);
                if (location == null) {
                    return Result.ok(chain, current);
                }
                // Resolve relative redirects
                String next = uri.resolve(location).toString();
                chain.add(next);
                current = next;
                continue;
            }

            return Result.ok(chain, current);
        }

        return Result.rejected(chain, current, "Too many redirects (>" + MAX_HOPS + ")");
    }

    InetAddress resolveAndValidate(String host) throws UnknownHostException {
        // Check for decimal IP encoding (e.g. 2130706433 = 127.0.0.1)
        try {
            long decimal = Long.parseLong(host);
            if (decimal >= 0 && decimal <= 0xFFFFFFFFL) {
                byte[] addr = new byte[4];
                addr[0] = (byte) ((decimal >> 24) & 0xFF);
                addr[1] = (byte) ((decimal >> 16) & 0xFF);
                addr[2] = (byte) ((decimal >> 8) & 0xFF);
                addr[3] = (byte) (decimal & 0xFF);
                InetAddress ip = InetAddress.getByAddress(addr);
                validateAddress(ip, host);
                return ip;
            }
        } catch (NumberFormatException ignored) {
        }

        InetAddress[] all = InetAddress.getAllByName(host);
        for (InetAddress addr : all) {
            validateAddress(addr, host);
        }
        return all[0];
    }

    private void validateAddress(InetAddress addr, String host) {
        if (addr.isLoopbackAddress())
            throw new SecurityException("Resolved to a private address: " + host + " -> loopback");
        if (addr.isSiteLocalAddress())
            throw new SecurityException("Resolved to a private address: " + host + " -> site-local");
        if (addr.isLinkLocalAddress())
            throw new SecurityException("Resolved to a private address: " + host + " -> link-local");
        if (addr.isMulticastAddress())
            throw new SecurityException("Resolved to a private address: " + host + " -> multicast");
        if (addr.isAnyLocalAddress())
            throw new SecurityException("Resolved to a private address: " + host + " -> wildcard");

        // Carrier-grade NAT: 100.64.0.0/10
        byte[] raw = addr.getAddress();
        if (raw.length == 4
                && (raw[0] & 0xFF) == 100
                && ((raw[1] & 0xFF) >= 64 && (raw[1] & 0xFF) <= 127)) {
            throw new SecurityException("Resolved to a private address: " + host + " -> carrier-grade NAT");
        }
    }

    private URI buildIpUri(URI original, InetAddress resolved) {
        String ipStr = resolved.getHostAddress();
        if (resolved instanceof Inet6Address) {
            ipStr = "[" + ipStr + "]";
        }
        int port = original.getPort();
        String portPart = port == -1 ? "" : ":" + port;
        String path = original.getRawPath() == null ? "" : original.getRawPath();
        String query = original.getRawQuery() == null ? "" : "?" + original.getRawQuery();
        return URI.create(original.getScheme() + "://" + ipStr + portPart + path + query);
    }

    private String hostHeader(URI uri) {
        int port = uri.getPort();
        if (port == -1 || (uri.getScheme().equalsIgnoreCase("http") && port == 80)
                || (uri.getScheme().equalsIgnoreCase("https") && port == 443)) {
            return uri.getHost();
        }
        return uri.getHost() + ":" + port;
    }

    public static class Result {
        private final List<String> chain;
        private final String finalUrl;
        private final boolean rejected;
        private final String rejectionReason;

        private Result(List<String> chain, String finalUrl, boolean rejected, String rejectionReason) {
            this.chain = chain;
            this.finalUrl = finalUrl;
            this.rejected = rejected;
            this.rejectionReason = rejectionReason;
        }

        static Result ok(List<String> chain, String finalUrl) {
            return new Result(chain, finalUrl, false, null);
        }

        static Result rejected(List<String> chain, String finalUrl, String reason) {
            return new Result(chain, finalUrl, true, reason);
        }

        public List<String> getChain() { return chain; }
        public String getFinalUrl() { return finalUrl; }
        public boolean isRejected() { return rejected; }
        public String getRejectionReason() { return rejectionReason; }

        public String chainSummary(int maxHops) {
            if (chain.size() <= 1) return chain.get(0);
            List<String> display = chain.size() <= maxHops + 1
                    ? chain
                    : chain.subList(0, maxHops + 1);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < display.size(); i++) {
                if (i > 0) sb.append(" → ");
                sb.append(shortenUrl(display.get(i)));
            }
            if (chain.size() > maxHops + 1) sb.append(" → …");
            return sb.toString();
        }

        private static String shortenUrl(String url) {
            try {
                URI u = URI.create(url);
                String host = u.getHost();
                String path = u.getPath();
                if (host == null) return url;
                if (path != null && path.length() > 20) path = path.substring(0, 20) + "…";
                return host + (path != null && !path.equals("/") ? path : "");
            } catch (Exception e) {
                return url.length() > 60 ? url.substring(0, 60) + "…" : url;
            }
        }
    }
}
