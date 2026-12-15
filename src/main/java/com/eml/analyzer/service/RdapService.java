package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.RdapDomainInfo;
import com.eml.analyzer.util.DomainUtils;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RdapService {

    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final Map<String, RdapDomainInfo> cache = new ConcurrentHashMap<>();
    private final boolean liveEnabled;

    @Autowired
    public RdapService(ObjectMapper objectMapper) {
        this(objectMapper, true);
    }

    public RdapService(ObjectMapper objectMapper, boolean liveEnabled) {
        this.objectMapper = objectMapper;
        this.liveEnabled = liveEnabled;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(2500))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    public RdapDomainInfo lookupDomain(String sourceField, String domain, boolean airGapped) {
        String nowIso = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        if (domain == null || domain.isBlank()) {
            return new RdapDomainInfo(sourceField, null, false, false, LookupStatus.NOT_APPLICABLE, null, null, false, null, nowIso, "No domain present");
        }
        String root = DomainUtils.extractRegistrableDomain(domain);
        if (root == null || root.isBlank()) {
            return new RdapDomainInfo(sourceField, domain, false, false, LookupStatus.NOT_APPLICABLE, null, null, false, null, nowIso, "Invalid domain format");
        }
        if (airGapped) {
            return new RdapDomainInfo(sourceField, root, false, false, LookupStatus.AIR_GAPPED, null, null, false, null, nowIso, "Air-gapped mode active");
        }
        if (!liveEnabled) {
            return new RdapDomainInfo(sourceField, root, false, false, LookupStatus.DISABLED, null, null, false, null, nowIso, "Offline test mode");
        }

        RdapDomainInfo cached = cache.get(root.toLowerCase(Locale.ROOT));
        if (cached != null) {
            return new RdapDomainInfo(
                    sourceField, cached.domain(), cached.queried(), cached.found(), cached.lookupStatus(),
                    cached.registrationDate(), cached.ageDays(), cached.newlyRegistered(), cached.registrar(), cached.lookupTimestamp(), cached.error()
            );
        }

        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("https://rdap.org/domain/" + root.toLowerCase(Locale.ROOT)))
                    .timeout(Duration.ofMillis(3500))
                    .header("Accept", "application/rdap+json, application/json")
                    .header("User-Agent", "EmailForensicsWorkbench/2.0")
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() == 404) {
                RdapDomainInfo nf = new RdapDomainInfo(sourceField, root, true, false, LookupStatus.NO_RESULT, null, null, false, null, nowIso, "Domain not found in RDAP");
                cache.put(root.toLowerCase(Locale.ROOT), nf);
                return nf;
            }
            if (response.statusCode() == 429) {
                return new RdapDomainInfo(sourceField, root, true, false, LookupStatus.RATE_LIMITED, null, null, false, null, nowIso, "RDAP rate limited (HTTP 429)");
            }
            if (response.statusCode() == 200 && response.body() != null) {
                JsonNode json = objectMapper.readTree(response.body());
                String regDateStr = null;
                JsonNode events = json.path("events");
                if (events.isArray()) {
                    for (JsonNode ev : events) {
                        if ("registration".equalsIgnoreCase(ev.path("eventAction").asText(""))) {
                            regDateStr = ev.path("eventDate").asText(null);
                            break;
                        }
                    }
                }
                String registrar = extractRegistrar(json);
                Long ageDays = computeAgeDays(regDateStr);
                boolean newlyRegistered = ageDays != null && ageDays >= 0 && ageDays < 30;
                LookupStatus status = regDateStr == null ? LookupStatus.NO_RESULT
                        : (newlyRegistered ? LookupStatus.SUSPICIOUS : LookupStatus.CLEAN);

                RdapDomainInfo info = new RdapDomainInfo(
                        sourceField, root, true, regDateStr != null, status,
                        regDateStr, ageDays, newlyRegistered, registrar, nowIso,
                        regDateStr == null ? "Registration event omitted by registry RDAP response" : null
                );
                cache.put(root.toLowerCase(Locale.ROOT), info);
                return info;
            }
            RdapDomainInfo err = new RdapDomainInfo(sourceField, root, true, false, LookupStatus.LOOKUP_FAILED, null, null, false, null, nowIso, "RDAP HTTP " + response.statusCode());
            cache.put(root.toLowerCase(Locale.ROOT), err);
            return err;
        } catch (Exception e) {
            return new RdapDomainInfo(sourceField, root, true, false, LookupStatus.LOOKUP_FAILED, null, null, false, null, nowIso, "RDAP lookup failed: " + e.getClass().getSimpleName());
        }
    }

    private Long computeAgeDays(String isoDate) {
        if (isoDate == null || isoDate.isBlank()) return null;
        try {
            return Math.max(0L, ChronoUnit.DAYS.between(OffsetDateTime.parse(isoDate).toInstant(), Instant.now()));
        } catch (Exception ignored) {
        }
        try {
            return Math.max(0L, ChronoUnit.DAYS.between(Instant.parse(isoDate), Instant.now()));
        } catch (Exception ignored) {
        }
        try {
            if (isoDate.length() >= 10) {
                LocalDate ld = LocalDate.parse(isoDate.substring(0, 10));
                return Math.max(0L, ChronoUnit.DAYS.between(ld.atStartOfDay().toInstant(ZoneOffset.UTC), Instant.now()));
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private String extractRegistrar(JsonNode json) {
        JsonNode entities = json.path("entities");
        if (!entities.isArray()) return null;
        for (JsonNode entity : entities) {
            JsonNode roles = entity.path("roles");
            boolean isRegistrar = false;
            if (roles.isArray()) {
                for (JsonNode r : roles) {
                    if ("registrar".equalsIgnoreCase(r.asText())) {
                        isRegistrar = true;
                        break;
                    }
                }
            }
            if (isRegistrar) {
                JsonNode vcard = entity.path("vcardArray");
                if (vcard.isArray() && vcard.size() > 1 && vcard.get(1).isArray()) {
                    for (JsonNode prop : vcard.get(1)) {
                        if (prop.isArray() && prop.size() >= 4 && "fn".equalsIgnoreCase(prop.get(0).asText())) {
                            return prop.get(3).asText();
                        }
                    }
                }
            }
        }
        return null;
    }
}
