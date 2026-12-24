package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.RdapDomainInfo;
import com.eml.analyzer.security.BoundedHttpClientUtils;
import com.eml.analyzer.security.SsrfSafeUrlChecker;
import com.eml.analyzer.security.SsrfSafeUrlChecker.PinnedHttpResponse;
import com.eml.analyzer.util.DomainUtils;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.IDN;
import java.net.SocketTimeoutException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

@Service
public class RdapService {

    private static final Logger log = LoggerFactory.getLogger(RdapService.class);

    private static final Pattern SAFE_DOMAIN_PATTERN = Pattern.compile(
            "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
    );

    private static final int MAX_CACHE_ENTRIES = 1_024;
    public static final long CACHE_TTL_MS = 300_000L;
    public static final long STALE_WINDOW_MS = 3_600_000L;

    private record CachedItem(
            RdapDomainInfo info,
            long fetchedAtMillis,
            long freshUntilMillis,
            long staleUntilMillis
    ) {}

    private final ObjectMapper objectMapper;
    private final SsrfSafeUrlChecker urlChecker;
    private final LongSupplier clockMillis;
    private final Map<String, CachedItem> cache = new ConcurrentHashMap<>();
    private final boolean liveEnabled;

    @Autowired
    public RdapService(
            ObjectMapper objectMapper,
            SsrfSafeUrlChecker urlChecker,
            @Value("${app.enrichment.live-enabled:true}") boolean liveEnabled
    ) {
        this(objectMapper, urlChecker, liveEnabled, System::currentTimeMillis);
    }

    public RdapService(
            ObjectMapper objectMapper,
            SsrfSafeUrlChecker urlChecker,
            boolean liveEnabled,
            LongSupplier clockMillis
    ) {
        this.objectMapper = objectMapper;
        this.urlChecker = urlChecker;
        this.liveEnabled = liveEnabled;
        this.clockMillis = clockMillis != null ? clockMillis : System::currentTimeMillis;
    }

    public RdapService(ObjectMapper objectMapper, SsrfSafeUrlChecker urlChecker) {
        this(objectMapper, urlChecker, true, System::currentTimeMillis);
    }

    public RdapService(ObjectMapper objectMapper) {
        this(objectMapper, new SsrfSafeUrlChecker(), true, System::currentTimeMillis);
    }

    public RdapService(ObjectMapper objectMapper, boolean liveEnabled) {
        this(objectMapper, new SsrfSafeUrlChecker(), liveEnabled, System::currentTimeMillis);
    }

    public RdapDomainInfo lookupDomain(String sourceField, String domain, boolean airGapped) {
        long nowMs = clockMillis.getAsLong();
        String nowIso = DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(nowMs));
        if (domain == null || domain.isBlank()) {
            return new RdapDomainInfo(sourceField, null, false, false, LookupStatus.NOT_APPLICABLE, null, null, false, null, nowIso, "No domain present");
        }
        String extractedRoot = DomainUtils.extractRegistrableDomain(domain);
        String asciiRoot = normalizeSafeAsciiDomain(extractedRoot);
        if (asciiRoot == null) {
            return new RdapDomainInfo(sourceField, domain, false, false, LookupStatus.NOT_APPLICABLE, null, null, false, null, nowIso, "Invalid domain format");
        }
        if (airGapped) {
            return new RdapDomainInfo(sourceField, asciiRoot, false, false, LookupStatus.AIR_GAPPED, null, null, false, null, nowIso, "Air-gapped mode active");
        }
        if (!liveEnabled) {
            return new RdapDomainInfo(sourceField, asciiRoot, false, false, LookupStatus.DISABLED, null, null, false, null, nowIso, "Offline test mode");
        }

        CachedItem cachedItem = cache.get(asciiRoot);
        if (cachedItem != null) {
            if (nowMs < cachedItem.freshUntilMillis()) {
                RdapDomainInfo c = cachedItem.info();
                long remSec = (cachedItem.freshUntilMillis() - nowMs) / 1000L;
                return new RdapDomainInfo(
                        sourceField, c.domain(), c.queried(), c.found(), c.lookupStatus(),
                        c.registrationDate(), c.ageDays(), c.newlyRegistered(), c.registrar(),
                        c.lookupTimestamp(), c.error(), true, remSec
                );
            }
            if (nowMs >= cachedItem.staleUntilMillis()) {
                cache.remove(asciiRoot, cachedItem);
                cachedItem = null;
            }
        }

        long ttlSec = CACHE_TTL_MS / 1000L;
        try {
            PinnedHttpResponse response = urlChecker.fetchGetSafely(
                    "https://rdap.org/domain/" + asciiRoot,
                    Map.of("Accept", "application/rdap+json, application/json"),
                    BoundedHttpClientUtils.DEFAULT_MAX_API_RESPONSE_BYTES
            );

            if (response.statusCode() == 404) {
                RdapDomainInfo nf = new RdapDomainInfo(sourceField, asciiRoot, true, false, LookupStatus.NO_RESULT,
                        null, null, false, null, nowIso, "Domain not found in RDAP", false, ttlSec);
                putCacheBounded(asciiRoot, nf, clockMillis.getAsLong());
                return nf;
            }
            if (response.statusCode() == 429) {
                return fallbackOrResult(sourceField, cachedItem, clockMillis.getAsLong(),
                        new RdapDomainInfo(sourceField, asciiRoot, true, false, LookupStatus.RATE_LIMITED,
                                null, null, false, null, nowIso, "RDAP rate limited (HTTP 429)", false, null));
            }
            if (response.statusCode() == 200 && response.body() != null && !response.body().isBlank()) {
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
                        sourceField, asciiRoot, true, regDateStr != null, status,
                        regDateStr, ageDays, newlyRegistered, registrar, nowIso,
                        regDateStr == null ? "Registration event omitted by registry RDAP response" : null,
                        false, ttlSec
                );
                putCacheBounded(asciiRoot, info, clockMillis.getAsLong());
                return info;
            }
            // Do not overwrite prior cached RDAP records on transient HTTP failures
            return fallbackOrResult(sourceField, cachedItem, clockMillis.getAsLong(),
                    new RdapDomainInfo(sourceField, asciiRoot, true, false, LookupStatus.LOOKUP_FAILED,
                            null, null, false, null, nowIso, "RDAP HTTP " + response.statusCode(), false, null));
        } catch (SocketTimeoutException te) {
            log.debug("RDAP lookup timed out for {}: {}", asciiRoot, te.toString());
            return fallbackOrResult(sourceField, cachedItem, clockMillis.getAsLong(),
                    new RdapDomainInfo(sourceField, asciiRoot, true, false, LookupStatus.TIMEOUT,
                            null, null, false, null, nowIso, "RDAP request timed out", false, null));
        } catch (SecurityException se) {
            log.warn("RDAP redirect blocked by SSRF guard for domain {}: {}", asciiRoot, se.getMessage());
            return new RdapDomainInfo(sourceField, asciiRoot, true, false, LookupStatus.LOOKUP_FAILED,
                    null, null, false, null, nowIso, "RDAP redirect blocked by SSRF policy", false, null);
        } catch (Exception e) {
            log.debug("RDAP lookup failed for {}: {}", asciiRoot, e.toString());
            return fallbackOrResult(sourceField, cachedItem, clockMillis.getAsLong(),
                    new RdapDomainInfo(sourceField, asciiRoot, true, false, LookupStatus.LOOKUP_FAILED,
                            null, null, false, null, nowIso, "RDAP lookup failed: " + e.getClass().getSimpleName(), false, null));
        }
    }

    private static RdapDomainInfo fallbackOrResult(String sourceField, CachedItem priorItem, long now, RdapDomainInfo liveError) {
        if (priorItem != null && now < priorItem.staleUntilMillis()) {
            long ageSec = Math.max(1L, (now - priorItem.fetchedAtMillis()) / 1000L);
            return priorItem.info().asStaleFallback(sourceField, ageSec, liveError.error());
        }
        return liveError;
    }

    private void putCacheBounded(String key, RdapDomainInfo val, long now) {
        if (val != null && val.lookupStatus().isCompletedTelemetry()) {
            if (cache.size() >= MAX_CACHE_ENTRIES) cache.clear();
            cache.put(key, new CachedItem(val, now, now + CACHE_TTL_MS, now + STALE_WINDOW_MS));
        }
    }

    private static String normalizeSafeAsciiDomain(String rawDomain) {
        if (rawDomain == null || rawDomain.isBlank() || rawDomain.length() > 253) return null;
        try {
            String ascii = IDN.toASCII(rawDomain.trim(), IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
            if (ascii.length() > 253 || !SAFE_DOMAIN_PATTERN.matcher(ascii).matches()) {
                return null;
            }
            return ascii;
        } catch (Exception e) {
            return null;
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
