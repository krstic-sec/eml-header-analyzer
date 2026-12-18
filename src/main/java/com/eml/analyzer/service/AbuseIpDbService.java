package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.security.BoundedHttpClientUtils;
import com.eml.analyzer.util.IpAddressUtils;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AbuseIpDbService {

    private static final Logger log = LoggerFactory.getLogger(AbuseIpDbService.class);
    private static final int MAX_CACHE_ENTRIES = 1_024;

    private final String staticApiKey;
    private final LocalConfigService configService;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final Map<String, AbuseIpDbResult> cache = new ConcurrentHashMap<>();
    private volatile String lastObservedKey = "";

    @Autowired
    public AbuseIpDbService(LocalConfigService configService, ObjectMapper objectMapper) {
        this.configService = configService;
        this.staticApiKey = "";
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(2500))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public AbuseIpDbService(String apiKey, ObjectMapper objectMapper) {
        this.configService = null;
        this.staticApiKey = apiKey != null ? apiKey.trim() : "";
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(2500))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @PreDestroy
    public void shutdown() {
        httpClient.shutdown();
        try {
            if (!httpClient.awaitTermination(Duration.ofSeconds(2))) {
                httpClient.shutdownNow();
            }
        } catch (InterruptedException ie) {
            httpClient.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    private String resolveApiKey() {
        String key = configService != null ? configService.getAbuseIpDbApiKey() : staticApiKey;
        String normalized = key != null ? key.trim() : "";
        if (!Objects.equals(lastObservedKey, normalized)) {
            lastObservedKey = normalized;
            cache.clear();
        }
        return normalized;
    }

    public boolean isEnabled() {
        return !resolveApiKey().isBlank();
    }

    public AbuseIpDbResult checkIp(String ip, boolean airGapped) {
        String activeKey = resolveApiKey();
        if (activeKey.isBlank()) return AbuseIpDbResult.disabled(ip);
        if (airGapped) return AbuseIpDbResult.skipped(ip, LookupStatus.AIR_GAPPED, "Air-gapped mode active");
        if (ip == null || ip.isBlank() || !IpAddressUtils.isIpLiteral(ip) || IpAddressUtils.isInternalIpv4(ip) || IpAddressUtils.isInternalIpv6(ip)) {
            return AbuseIpDbResult.skipped(ip, LookupStatus.NOT_APPLICABLE, "Private/invalid IP skipped");
        }

        AbuseIpDbResult cached = cache.get(ip);
        if (cached != null) return cached;

        String reportUrl = "https://www.abuseipdb.com/check/" + ip;
        try {
            String encodedIp = URLEncoder.encode(ip, StandardCharsets.UTF_8);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.abuseipdb.com/api/v2/check?ipAddress=" + encodedIp + "&maxAgeInDays=90"))
                    .timeout(Duration.ofMillis(3500))
                    .header("Key", activeKey)
                    .header("Accept", "application/json")
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request, BoundedHttpClientUtils.boundedString());
            if (response.statusCode() == 429) {
                return new AbuseIpDbResult(true, true, LookupStatus.RATE_LIMITED, ip, 0, 0, null, null, null, false, reportUrl, "Rate limited (HTTP 429)");
            }
            if (response.statusCode() == 200 && response.body() != null) {
                JsonNode data = objectMapper.readTree(response.body()).path("data");
                int score = data.path("abuseConfidenceScore").asInt(0);
                int reports = data.path("totalReports").asInt(0);
                String usageType = data.path("usageType").asText("N/A");
                String isp = data.path("isp").asText("N/A");
                String countryCode = data.path("countryCode").asText("--");
                boolean isTor = data.path("isTor").asBoolean(false);
                LookupStatus st = (score >= 50 || isTor) ? LookupStatus.MALICIOUS
                        : (score >= 25 ? LookupStatus.SUSPICIOUS : LookupStatus.CLEAN);

                AbuseIpDbResult result = new AbuseIpDbResult(true, true, st, ip, score, reports, usageType, isp, countryCode, isTor, reportUrl, null);
                if (cache.size() >= MAX_CACHE_ENTRIES) cache.clear();
                cache.put(ip, result);
                return result;
            }
            AbuseIpDbResult err = new AbuseIpDbResult(true, true, LookupStatus.LOOKUP_FAILED, ip, 0, 0, null, null, null, false, reportUrl, "HTTP " + response.statusCode());
            if (cache.size() >= MAX_CACHE_ENTRIES) cache.clear();
            cache.put(ip, err);
            return err;
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            log.debug("AbuseIPDB lookup interrupted for {}", ip);
            return new AbuseIpDbResult(true, true, LookupStatus.LOOKUP_FAILED, ip, 0, 0, null, null, null, false, reportUrl, "Lookup interrupted");
        } catch (Exception e) {
            log.debug("AbuseIPDB lookup failed for {}: {}", ip, e.toString());
            return new AbuseIpDbResult(true, true, LookupStatus.LOOKUP_FAILED, ip, 0, 0, null, null, null, false, reportUrl, "Lookup error: " + e.getClass().getSimpleName());
        }
    }
}
