package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.UrlHausResult;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class UrlHausService {

    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final Map<String, UrlHausResult> cache = new ConcurrentHashMap<>();
    private final boolean liveEnabled;

    @Autowired
    public UrlHausService(ObjectMapper objectMapper) {
        this(objectMapper, true);
    }

    public UrlHausService(ObjectMapper objectMapper, boolean liveEnabled) {
        this.objectMapper = objectMapper;
        this.liveEnabled = liveEnabled;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(2500))
                .build();
    }

    public UrlHausResult checkUrl(String rawUrl, boolean airGapped) {
        if (airGapped) return UrlHausResult.skipped("url", LookupStatus.AIR_GAPPED, "Air-gapped mode active");
        if (!liveEnabled) return UrlHausResult.skipped("url", LookupStatus.DISABLED, "Offline test mode");
        if (rawUrl == null || rawUrl.isBlank()) return UrlHausResult.skipped("url", LookupStatus.NOT_APPLICABLE, "Empty URL");

        String key = "url:" + rawUrl;
        UrlHausResult cached = cache.get(key);
        if (cached != null) return cached;

        UrlHausResult result = postQuery(
                "https://urlhaus-api.abuse.ch/v1/url/",
                "url=" + URLEncoder.encode(rawUrl, StandardCharsets.UTF_8),
                "url"
        );
        cache.put(key, result);
        return result;
    }

    public UrlHausResult checkPayloadHash(String sha256, boolean airGapped) {
        if (airGapped) return UrlHausResult.skipped("payload", LookupStatus.AIR_GAPPED, "Air-gapped mode active");
        if (!liveEnabled) return UrlHausResult.skipped("payload", LookupStatus.DISABLED, "Offline test mode");
        if (sha256 == null || sha256.isBlank()) return UrlHausResult.skipped("payload", LookupStatus.NOT_APPLICABLE, "Empty hash");

        String key = "sha256:" + sha256.toLowerCase();
        UrlHausResult cached = cache.get(key);
        if (cached != null) return cached;

        UrlHausResult result = postQuery(
                "https://urlhaus-api.abuse.ch/v1/payload/",
                "sha256_hash=" + URLEncoder.encode(sha256, StandardCharsets.UTF_8),
                "payload"
        );
        cache.put(key, result);
        return result;
    }

    private UrlHausResult postQuery(String endpoint, String formBody, String queryType) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(endpoint))
                    .timeout(Duration.ofMillis(3000))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("User-Agent", "EmailForensicsWorkbench/2.0")
                    .POST(HttpRequest.BodyPublishers.ofString(formBody))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() == 429) {
                return new UrlHausResult(true, false, LookupStatus.RATE_LIMITED, queryType, "RATE_LIMITED", null, List.of(), null, "HTTP 429");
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
                    return new UrlHausResult(true, true, LookupStatus.MALICIOUS, queryType, urlStatus, threat, tags, ref, null);
                }
                return new UrlHausResult(true, false, LookupStatus.NO_RESULT, queryType, qStatus.isBlank() ? "no_results" : qStatus, null, List.of(), null, null);
            }
            return new UrlHausResult(true, false, LookupStatus.LOOKUP_FAILED, queryType, "HTTP_" + response.statusCode(), null, List.of(), null, "HTTP " + response.statusCode());
        } catch (Exception e) {
            return new UrlHausResult(true, false, LookupStatus.LOOKUP_FAILED, queryType, "ERROR", null, List.of(), null, e.getClass().getSimpleName());
        }
    }
}
