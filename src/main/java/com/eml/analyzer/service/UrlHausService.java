package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.UrlHausResult;
import com.eml.analyzer.security.BoundedHttpClientUtils;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class UrlHausService {

    private static final Logger log = LoggerFactory.getLogger(UrlHausService.class);
    private static final java.util.regex.Pattern SHA256_HEX = java.util.regex.Pattern.compile("^[a-fA-F0-9]{64}$");

    private static final int MAX_CACHE_ENTRIES = 1_024;
    public static final long CACHE_TTL_MS = 300_000L;

    public record RawHttpReply(int statusCode, String body) {}

    @FunctionalInterface
    public interface UrlHausTransport {
        RawHttpReply postForm(String endpoint, String formBody) throws Exception;
    }

    private record CachedItem(UrlHausResult result, long expiresAtMillis) {}

    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final UrlHausTransport transport;
    private final Map<String, CachedItem> cache = new ConcurrentHashMap<>();
    private final boolean liveEnabled;

    @Autowired
    public UrlHausService(
            ObjectMapper objectMapper,
            @Value("${app.enrichment.live-enabled:true}") boolean liveEnabled
    ) {
        this(objectMapper, liveEnabled, null);
    }

    public UrlHausService(ObjectMapper objectMapper) {
        this(objectMapper, true, null);
    }

    public UrlHausService(ObjectMapper objectMapper, boolean liveEnabled, UrlHausTransport customTransport) {
        this.objectMapper = objectMapper;
        this.liveEnabled = liveEnabled;
        this.httpClient = customTransport == null
                ? HttpClient.newBuilder()
                        .connectTimeout(Duration.ofMillis(2500))
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build()
                : null;
        this.transport = customTransport != null ? customTransport : this::defaultPostForm;
    }

    private RawHttpReply defaultPostForm(String endpoint, String formBody) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(endpoint))
                .timeout(Duration.ofMillis(3000))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("User-Agent", "EmailForensicsWorkbench/2.0")
                .POST(HttpRequest.BodyPublishers.ofString(formBody))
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

    public UrlHausResult checkUrl(String rawUrl, boolean airGapped) {
        if (airGapped) return UrlHausResult.skipped("url", LookupStatus.AIR_GAPPED, "Air-gapped mode active");
        if (!liveEnabled) return UrlHausResult.skipped("url", LookupStatus.DISABLED, "Offline test mode");
        if (rawUrl == null || rawUrl.isBlank()) return UrlHausResult.skipped("url", LookupStatus.NOT_APPLICABLE, "Empty URL");

        String key = "url:" + rawUrl;
        UrlHausResult cached = getValidCached(key);
        if (cached != null) return cached;

        UrlHausResult result = postQuery(
                "https://urlhaus-api.abuse.ch/v1/url/",
                "url=" + URLEncoder.encode(rawUrl, StandardCharsets.UTF_8),
                "url"
        );
        cacheIfDefinitive(key, result);
        return result;
    }

    public UrlHausResult checkPayloadHash(String sha256, boolean airGapped) {
        if (airGapped) return UrlHausResult.skipped("payload", LookupStatus.AIR_GAPPED, "Air-gapped mode active");
        if (!liveEnabled) return UrlHausResult.skipped("payload", LookupStatus.DISABLED, "Offline test mode");
        if (sha256 == null || sha256.isBlank() || !SHA256_HEX.matcher(sha256.trim()).matches()) {
            return UrlHausResult.skipped("payload", LookupStatus.NOT_APPLICABLE, "Invalid or empty SHA-256 hash");
        }

        String key = "sha256:" + sha256.toLowerCase();
        UrlHausResult cached = getValidCached(key);
        if (cached != null) return cached;

        UrlHausResult result = postQuery(
                "https://urlhaus-api.abuse.ch/v1/payload/",
                "sha256_hash=" + URLEncoder.encode(sha256, StandardCharsets.UTF_8),
                "payload"
        );
        cacheIfDefinitive(key, result);
        return result;
    }

    private UrlHausResult getValidCached(String key) {
        CachedItem item = cache.get(key);
        if (item == null) return null;
        long now = System.currentTimeMillis();
        if (now >= item.expiresAtMillis()) {
            cache.remove(key, item);
            return null;
        }
        return item.result().asCachedHit((item.expiresAtMillis() - now) / 1000L);
    }

    private void cacheIfDefinitive(String key, UrlHausResult res) {
        if (res != null && res.lookupStatus().isCompletedTelemetry()) {
            if (cache.size() >= MAX_CACHE_ENTRIES) cache.clear();
            cache.put(key, new CachedItem(res, System.currentTimeMillis() + CACHE_TTL_MS));
        }
    }

    private UrlHausResult postQuery(String endpoint, String formBody, String queryType) {
        String ts = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        long ttlSec = CACHE_TTL_MS / 1000L;
        try {
            RawHttpReply response = transport.postForm(endpoint, formBody);
            if (response.statusCode() == 429) {
                return new UrlHausResult(true, false, LookupStatus.RATE_LIMITED, queryType,
                        "RATE_LIMITED", null, List.of(), null, "HTTP 429", ts, false, null);
            }
            if (response.statusCode() == 200 && response.body() != null) {
                JsonNode json = objectMapper.readTree(response.body());
                String qStatus = json.path("query_status").asText("");
                if ("ok".equalsIgnoreCase(qStatus)) {
                    String threat = json.path("threat").asText(json.path("signature").asText("malware"));
                    String urlStatus = json.path("url_status").asText("listed");
                    String ref = json.path("urlhaus_reference").asText(null);
                    List<String> tags = new ArrayList<>();
                    JsonNode tagsNode = json.path("tags");
                    if (tagsNode.isArray()) {
                        for (JsonNode t : tagsNode) {
                            if (!t.isNull()) tags.add(t.asText());
                        }
                    }
                    return new UrlHausResult(true, true, LookupStatus.MALICIOUS, queryType,
                            urlStatus, threat, tags, ref, null, ts, false, ttlSec);
                }
                return new UrlHausResult(true, false, LookupStatus.NO_RESULT, queryType,
                        qStatus.isBlank() ? "no_results" : qStatus, null, List.of(), null, null, ts, false, ttlSec);
            }
            return new UrlHausResult(true, false, LookupStatus.LOOKUP_FAILED, queryType,
                    "HTTP_" + response.statusCode(), null, List.of(), null, "HTTP " + response.statusCode(), ts, false, null);
        } catch (HttpTimeoutException | SocketTimeoutException te) {
            log.debug("URLhaus {} lookup timed out: {}", queryType, te.toString());
            return new UrlHausResult(true, false, LookupStatus.TIMEOUT, queryType,
                    "TIMEOUT", null, List.of(), null, "URLhaus request timed out", ts, false, null);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            log.debug("URLhaus {} lookup interrupted", queryType);
            return new UrlHausResult(true, false, LookupStatus.TIMEOUT, queryType,
                    "TIMEOUT", null, List.of(), null, "Lookup timed out / interrupted", ts, false, null);
        } catch (Exception e) {
            log.debug("URLhaus {} lookup failed: {}", queryType, e.toString());
            return new UrlHausResult(true, false, LookupStatus.LOOKUP_FAILED, queryType,
                    "ERROR", null, List.of(), null, e.getClass().getSimpleName(), ts, false, null);
        }
    }
}
