package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.VirusTotalResult;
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
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

@Service
public class VirusTotalService {

    private static final Logger log = LoggerFactory.getLogger(VirusTotalService.class);
    private static final java.util.regex.Pattern SHA256_HEX = java.util.regex.Pattern.compile("^[a-fA-F0-9]{64}$");
    private static final int FREE_TIER_MAX_PER_MIN = 4;
    private static final long WINDOW_MS = 60_000L;
    private static final int MAX_CACHE_ENTRIES = 1_024;
    public static final long CACHE_TTL_MS = 300_000L;
    public static final long STALE_WINDOW_MS = 3_600_000L;

    public record RawHttpReply(int statusCode, String body) {}

    @FunctionalInterface
    public interface VtTransport {
        RawHttpReply get(String apiUrl, String apiKey) throws Exception;
    }

    private record CachedItem(
            VirusTotalResult result,
            long fetchedAtMillis,
            long freshUntilMillis,
            long staleUntilMillis
    ) {}

    private final String staticApiKey;
    private final LocalConfigService configService;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final VtTransport transport;
    private final LongSupplier clockMillis;
    private final Map<String, CachedItem> cache = new ConcurrentHashMap<>();
    private final Deque<Long> requestTimestamps = new ArrayDeque<>();
    private volatile String lastObservedKey = "";

    @Autowired
    public VirusTotalService(LocalConfigService configService, ObjectMapper objectMapper) {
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

    public VirusTotalService(String apiKey, ObjectMapper objectMapper) {
        this(apiKey, objectMapper, null, System::currentTimeMillis);
    }

    public VirusTotalService(String apiKey, ObjectMapper objectMapper, VtTransport customTransport) {
        this(apiKey, objectMapper, customTransport, System::currentTimeMillis);
    }

    public VirusTotalService(
            String apiKey,
            ObjectMapper objectMapper,
            VtTransport customTransport,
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
                .header("x-apikey", activeKey)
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
        String key = configService != null ? configService.getVtApiKey() : staticApiKey;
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

    public VirusTotalResult checkIp(String ip, boolean airGapped) {
        String activeKey = resolveApiKey();
        if (activeKey.isBlank()) return VirusTotalResult.disabled("ip", ip);
        if (airGapped) return VirusTotalResult.skipped("ip", ip, LookupStatus.AIR_GAPPED, "Air-gapped mode active");
        if (ip == null || ip.isBlank() || !IpAddressUtils.isIpLiteral(ip) || IpAddressUtils.isInternalIpv4(ip) || IpAddressUtils.isInternalIpv6(ip)) {
            return VirusTotalResult.skipped("ip", ip, LookupStatus.NOT_APPLICABLE, "Private/invalid IP skipped");
        }

        String cacheKey = "ip:" + ip;
        long now = clockMillis.getAsLong();
        CachedItem item = cache.get(cacheKey);
        if (item != null) {
            if (now < item.freshUntilMillis()) {
                return item.result().asCachedHit((item.freshUntilMillis() - now) / 1000L);
            }
            if (now >= item.staleUntilMillis()) {
                cache.remove(cacheKey, item);
                item = null;
            }
        }

        if (!tryAcquireRateSlot()) {
            String reason = "Free-tier rate limit (4 req/min) reached";
            if (item != null) {
                return item.result().asStaleFallback(Math.max(1L, (now - item.fetchedAtMillis()) / 1000L), reason);
            }
            return VirusTotalResult.skipped("ip", ip, LookupStatus.RATE_LIMITED, reason);
        }

        String encodedIp = URLEncoder.encode(ip.trim(), StandardCharsets.UTF_8);
        VirusTotalResult result = executeLookup(activeKey, "ip", ip,
                "https://www.virustotal.com/api/v3/ip_addresses/" + encodedIp,
                "https://www.virustotal.com/gui/ip-address/" + encodedIp);
        return resolvePostLookup(cacheKey, item, result, clockMillis.getAsLong());
    }

    public VirusTotalResult checkFileHash(String sha256, boolean airGapped) {
        String activeKey = resolveApiKey();
        if (activeKey.isBlank()) return VirusTotalResult.disabled("file", sha256);
        if (airGapped) return VirusTotalResult.skipped("file", sha256, LookupStatus.AIR_GAPPED, "Air-gapped mode active");
        if (sha256 == null || sha256.isBlank() || !SHA256_HEX.matcher(sha256.trim()).matches()) {
            return VirusTotalResult.skipped("file", sha256, LookupStatus.NOT_APPLICABLE, "Invalid or empty SHA-256 hash");
        }

        String cacheKey = "file:" + sha256.toLowerCase();
        long now = clockMillis.getAsLong();
        CachedItem item = cache.get(cacheKey);
        if (item != null) {
            if (now < item.freshUntilMillis()) {
                return item.result().asCachedHit((item.freshUntilMillis() - now) / 1000L);
            }
            if (now >= item.staleUntilMillis()) {
                cache.remove(cacheKey, item);
                item = null;
            }
        }

        if (!tryAcquireRateSlot()) {
            String reason = "Free-tier rate limit (4 req/min) reached";
            if (item != null) {
                return item.result().asStaleFallback(Math.max(1L, (now - item.fetchedAtMillis()) / 1000L), reason);
            }
            return VirusTotalResult.skipped("file", sha256, LookupStatus.RATE_LIMITED, reason);
        }

        VirusTotalResult result = executeLookup(activeKey, "file", sha256,
                "https://www.virustotal.com/api/v3/files/" + sha256,
                "https://www.virustotal.com/gui/file/" + sha256);
        return resolvePostLookup(cacheKey, item, result, clockMillis.getAsLong());
    }

    private VirusTotalResult resolvePostLookup(String key, CachedItem priorItem, VirusTotalResult liveResult, long now) {
        if (liveResult != null && liveResult.lookupStatus().isCompletedTelemetry()) {
            if (cache.size() >= MAX_CACHE_ENTRIES) cache.clear();
            cache.put(key, new CachedItem(liveResult, now, now + CACHE_TTL_MS, now + STALE_WINDOW_MS));
            return liveResult;
        }
        if (priorItem != null && now < priorItem.staleUntilMillis() && isTransientOutage(liveResult)) {
            long ageSec = Math.max(1L, (now - priorItem.fetchedAtMillis()) / 1000L);
            return priorItem.result().asStaleFallback(ageSec, liveResult.error());
        }
        return liveResult;
    }

    private static boolean isTransientOutage(VirusTotalResult res) {
        if (res == null || res.lookupStatus() == null) return false;
        return res.lookupStatus() == LookupStatus.TIMEOUT
                || res.lookupStatus() == LookupStatus.LOOKUP_FAILED
                || res.lookupStatus() == LookupStatus.RATE_LIMITED;
    }

    private VirusTotalResult executeLookup(String activeKey, String type, String target, String apiUrl, String guiUrl) {
        String ts = DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(clockMillis.getAsLong()));
        long ttlSec = CACHE_TTL_MS / 1000L;
        try {
            RawHttpReply response = transport.get(apiUrl, activeKey);
            if (response.statusCode() == 404) {
                return new VirusTotalResult(true, true, false, LookupStatus.NO_RESULT, type, target,
                        0, 0, 0, 0, 0, guiUrl, "Not observed in VirusTotal", ts, false, ttlSec);
            }
            if (response.statusCode() == 429) {
                return new VirusTotalResult(true, true, false, LookupStatus.RATE_LIMITED, type, target,
                        0, 0, 0, 0, 0, guiUrl, "VirusTotal API quota exceeded (HTTP 429)", ts, false, null);
            }
            if (response.statusCode() == 200 && response.body() != null) {
                JsonNode stats = objectMapper.readTree(response.body()).path("data").path("attributes").path("last_analysis_stats");
                int malicious = stats.path("malicious").asInt(0);
                int suspicious = stats.path("suspicious").asInt(0);
                int harmless = stats.path("harmless").asInt(0);
                int undetected = stats.path("undetected").asInt(0);
                int timeout = stats.path("timeout").asInt(0);
                int total = malicious + suspicious + harmless + undetected + timeout;
                LookupStatus status = malicious > 0 ? LookupStatus.MALICIOUS
                        : (suspicious > 0 ? LookupStatus.SUSPICIOUS : (total > 0 ? LookupStatus.CLEAN : LookupStatus.NO_RESULT));
                return new VirusTotalResult(true, true, true, status, type, target,
                        malicious, suspicious, harmless, undetected, total, guiUrl, null, ts, false, ttlSec);
            }
            return new VirusTotalResult(true, true, false, LookupStatus.LOOKUP_FAILED, type, target,
                    0, 0, 0, 0, 0, guiUrl, "HTTP " + response.statusCode(), ts, false, null);
        } catch (HttpTimeoutException | SocketTimeoutException te) {
            log.debug("VirusTotal {} lookup timed out for {}: {}", type, target, te.toString());
            return new VirusTotalResult(true, true, false, LookupStatus.TIMEOUT, type, target,
                    0, 0, 0, 0, 0, guiUrl, "VirusTotal request timed out", ts, false, null);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            log.debug("VirusTotal {} lookup interrupted for {}", type, target);
            return new VirusTotalResult(true, true, false, LookupStatus.TIMEOUT, type, target,
                    0, 0, 0, 0, 0, guiUrl, "Lookup timed out / interrupted", ts, false, null);
        } catch (Exception e) {
            log.debug("VirusTotal {} lookup failed for {}: {}", type, target, e.toString());
            return new VirusTotalResult(true, true, false, LookupStatus.LOOKUP_FAILED, type, target,
                    0, 0, 0, 0, 0, guiUrl, "Lookup error: " + e.getClass().getSimpleName(), ts, false, null);
        }
    }

    private synchronized boolean tryAcquireRateSlot() {
        long now = clockMillis.getAsLong();
        while (!requestTimestamps.isEmpty() && now - requestTimestamps.peekFirst() >= WINDOW_MS) {
            requestTimestamps.pollFirst();
        }
        if (requestTimestamps.size() >= FREE_TIER_MAX_PER_MIN) return false;
        requestTimestamps.addLast(now);
        return true;
    }
}
