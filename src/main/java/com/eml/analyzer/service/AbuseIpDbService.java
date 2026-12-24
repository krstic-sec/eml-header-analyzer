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

import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

@Service
public class AbuseIpDbService {

    private static final Logger log = LoggerFactory.getLogger(AbuseIpDbService.class);
    private static final int MAX_CACHE_ENTRIES = 1_024;
    public static final long CACHE_TTL_MS = 300_000L;
    public static final long STALE_WINDOW_MS = 3_600_000L;

    public record RawHttpReply(int statusCode, String body) {}

    @FunctionalInterface
    public interface AbuseTransport {
        RawHttpReply get(String apiUrl, String apiKey) throws Exception;
    }

    private record CachedItem(
            AbuseIpDbResult result,
            long fetchedAtMillis,
            long freshUntilMillis,
            long staleUntilMillis
    ) {}

    private final String staticApiKey;
    private final LocalConfigService configService;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final AbuseTransport transport;
    private final LongSupplier clockMillis;
    private final Map<String, CachedItem> cache = new ConcurrentHashMap<>();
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
        this.transport = this::defaultHttpGet;
        this.clockMillis = System::currentTimeMillis;
    }

    public AbuseIpDbService(String apiKey, ObjectMapper objectMapper) {
        this(apiKey, objectMapper, null, System::currentTimeMillis);
    }

    public AbuseIpDbService(String apiKey, ObjectMapper objectMapper, AbuseTransport customTransport) {
        this(apiKey, objectMapper, customTransport, System::currentTimeMillis);
    }

    public AbuseIpDbService(
            String apiKey,
            ObjectMapper objectMapper,
            AbuseTransport customTransport,
            LongSupplier clockMillis
    ) {
        this.configService = null;
        this.staticApiKey = apiKey != null ? apiKey.trim() : "";
        this.objectMapper = objectMapper;
        this.httpClient = customTransport == null
                ? HttpClient.newBuilder()
                        .connectTimeout(Duration.ofMillis(2500))
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build()
                : null;
        this.transport = customTransport != null ? customTransport : this::defaultHttpGet;
        this.clockMillis = clockMillis != null ? clockMillis : System::currentTimeMillis;
    }

    private RawHttpReply defaultHttpGet(String apiUrl, String activeKey) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(apiUrl))
                .timeout(Duration.ofMillis(3500))
                .header("Key", activeKey)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> response = httpClient.send(request, BoundedHttpClientUtils.boundedString());
        return new RawHttpReply(response.statusCode(), response.body());
    }

    @PreDestroy
    public void shutdown() {
        if (httpClient == null) return;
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

        CachedItem item = cache.get(ip);
        long now = clockMillis.getAsLong();
        if (item != null) {
            if (now < item.freshUntilMillis()) {
                return item.result().asCachedHit((item.freshUntilMillis() - now) / 1000L);
            }
            if (now >= item.staleUntilMillis()) {
                cache.remove(ip, item);
                item = null;
            }
        }

        String ts = DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(now));
        long ttlSec = CACHE_TTL_MS / 1000L;
        String reportUrl = "https://www.abuseipdb.com/check/" + ip;
        try {
            String encodedIp = URLEncoder.encode(ip, StandardCharsets.UTF_8);
            RawHttpReply response = transport.get(
                    "https://api.abuseipdb.com/api/v2/check?ipAddress=" + encodedIp + "&maxAgeInDays=90",
                    activeKey
            );
            if (response.statusCode() == 429) {
                return fallbackOrResult(item, clockMillis.getAsLong(), new AbuseIpDbResult(
                        true, true, LookupStatus.RATE_LIMITED, ip, 0, 0,
                        null, null, null, false, reportUrl, "Rate limited (HTTP 429)", ts, false, null));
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

                AbuseIpDbResult result = new AbuseIpDbResult(true, true, st, ip, score, reports,
                        usageType, isp, countryCode, isTor, reportUrl, null, ts, false, ttlSec);
                long fetched = clockMillis.getAsLong();
                if (cache.size() >= MAX_CACHE_ENTRIES) cache.clear();
                cache.put(ip, new CachedItem(result, fetched, fetched + CACHE_TTL_MS, fetched + STALE_WINDOW_MS));
                return result;
            }
            // Do NOT overwrite prior cached intelligence on transient HTTP error responses
            return fallbackOrResult(item, clockMillis.getAsLong(), new AbuseIpDbResult(
                    true, true, LookupStatus.LOOKUP_FAILED, ip, 0, 0,
                    null, null, null, false, reportUrl, "HTTP " + response.statusCode(), ts, false, null));
        } catch (HttpTimeoutException | SocketTimeoutException te) {
            log.debug("AbuseIPDB lookup timed out for {}: {}", ip, te.toString());
            return fallbackOrResult(item, clockMillis.getAsLong(), new AbuseIpDbResult(
                    true, true, LookupStatus.TIMEOUT, ip, 0, 0,
                    null, null, null, false, reportUrl, "AbuseIPDB request timed out", ts, false, null));
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            log.debug("AbuseIPDB lookup interrupted for {}", ip);
            return fallbackOrResult(item, clockMillis.getAsLong(), new AbuseIpDbResult(
                    true, true, LookupStatus.TIMEOUT, ip, 0, 0,
                    null, null, null, false, reportUrl, "Lookup timed out / interrupted", ts, false, null));
        } catch (Exception e) {
            log.debug("AbuseIPDB lookup failed for {}: {}", ip, e.toString());
            return fallbackOrResult(item, clockMillis.getAsLong(), new AbuseIpDbResult(
                    true, true, LookupStatus.LOOKUP_FAILED, ip, 0, 0,
                    null, null, null, false, reportUrl, "Lookup error: " + e.getClass().getSimpleName(), ts, false, null));
        }
    }

    private static AbuseIpDbResult fallbackOrResult(CachedItem priorItem, long now, AbuseIpDbResult liveError) {
        if (priorItem != null && now < priorItem.staleUntilMillis()) {
            long ageSec = Math.max(1L, (now - priorItem.fetchedAtMillis()) / 1000L);
            return priorItem.result().asStaleFallback(ageSec, liveError.error());
        }
        return liveError;
    }
}
