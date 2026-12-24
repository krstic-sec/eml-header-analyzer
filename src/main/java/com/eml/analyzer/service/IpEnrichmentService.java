package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.SpamhausResult;
import com.eml.analyzer.model.VirusTotalResult;
import com.eml.analyzer.security.BoundedHttpClientUtils;
import com.eml.analyzer.util.IpAddressUtils;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.naming.Context;
import javax.naming.NameNotFoundException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.net.InetAddress;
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
import java.util.Hashtable;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class IpEnrichmentService {

    private static final Logger log = LoggerFactory.getLogger(IpEnrichmentService.class);

    private static final int MAX_CACHE_ENTRIES = 1_024;
    public static final long CACHE_TTL_MS = 300_000L;

    public static final String CLEARTEXT_GEOIP_DISABLED_DETAIL =
            "Cleartext HTTP GeoIP disabled by default (set app.enrichment.cleartext-geoip-enabled=true to opt in)";

    public record RawHttpReply(int statusCode, String body) {}

    @FunctionalInterface
    public interface PtrResolver {
        String resolvePtr(String arpaDomain) throws Exception;
    }

    @FunctionalInterface
    public interface GeoHttpFetcher {
        RawHttpReply fetch(String url) throws Exception;
    }

    private record PtrOutcome(
            String ptrRecord,
            LookupStatus status,
            String error,
            String timestampUtc,
            boolean cached,
            Long ttlSeconds
    ) {}

    private record GeoOutcome(
            String country,
            String countryCode,
            String city,
            String asn,
            String isp,
            LookupStatus status,
            String error,
            String timestampUtc,
            boolean cached,
            Long ttlSeconds
    ) {}

    private record CachedPtr(PtrOutcome outcome, long expiresAtMillis) {}
    private record CachedGeo(GeoOutcome outcome, long expiresAtMillis) {}

    private final Map<String, CachedPtr> ptrCache = new ConcurrentHashMap<>();
    private final Map<String, CachedGeo> geoCache = new ConcurrentHashMap<>();
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final DnsForensicsService dnsForensicsService;
    private final VirusTotalService virusTotalService;
    private final AbuseIpDbService abuseIpDbService;
    private final boolean liveEnabled;
    private final boolean cleartextGeoIpEnabled;
    private final PtrResolver ptrResolver;
    private final GeoHttpFetcher geoHttpFetcher;

    @Autowired
    public IpEnrichmentService(
            ObjectMapper objectMapper,
            DnsForensicsService dnsForensicsService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService,
            @Value("${app.enrichment.live-enabled:true}") boolean liveEnabled,
            @Value("${app.enrichment.cleartext-geoip-enabled:false}") boolean cleartextGeoIpEnabled
    ) {
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.dnsForensicsService = dnsForensicsService;
        this.virusTotalService = virusTotalService;
        this.abuseIpDbService = abuseIpDbService;
        this.liveEnabled = liveEnabled;
        this.cleartextGeoIpEnabled = cleartextGeoIpEnabled;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(2000))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        this.ptrResolver = this::queryJndiPtr;
        this.geoHttpFetcher = this::executeGeoHttpGet;
    }

    public IpEnrichmentService(
            ObjectMapper objectMapper,
            DnsForensicsService dnsForensicsService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService,
            boolean liveEnabled
    ) {
        this(objectMapper, dnsForensicsService, virusTotalService, abuseIpDbService, liveEnabled, false);
    }

    public IpEnrichmentService(
            ObjectMapper objectMapper,
            DnsForensicsService dnsForensicsService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService
    ) {
        this(objectMapper, dnsForensicsService, virusTotalService, abuseIpDbService, true, false);
    }

    public IpEnrichmentService(
            ObjectMapper objectMapper,
            DnsForensicsService dnsForensicsService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService,
            boolean liveEnabled,
            boolean cleartextGeoIpEnabled,
            PtrResolver customPtrResolver,
            GeoHttpFetcher customGeoHttpFetcher
    ) {
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.dnsForensicsService = dnsForensicsService;
        this.virusTotalService = virusTotalService;
        this.abuseIpDbService = abuseIpDbService;
        this.liveEnabled = liveEnabled;
        this.cleartextGeoIpEnabled = cleartextGeoIpEnabled;
        this.httpClient = null;
        this.ptrResolver = Objects.requireNonNull(customPtrResolver, "customPtrResolver");
        this.geoHttpFetcher = Objects.requireNonNull(customGeoHttpFetcher, "customGeoHttpFetcher");
    }

    public boolean isCleartextGeoIpEnabled() {
        return cleartextGeoIpEnabled;
    }

    @PreDestroy
    public void shutdown() {
        if (httpClient == null) {
            return;
        }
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

    public IpEnrichment enrich(IpEntry entry, boolean airGapped) {
        if (entry == null) return null;
        String nowIso = nowIsoUtc();

        if (entry.internal()) {
            return new IpEnrichment(
                    entry.ip(), entry.version(), true,
                    "internal.local", "INTERNAL", "--", "RFC1918 / Local", "PRIVATE", "Internal Network", true,
                    new SpamhausResult(entry.ip(), false, false, LookupStatus.NOT_APPLICABLE, List.of(), "Private IP skipped"),
                    VirusTotalResult.skipped("ip", entry.ip(), LookupStatus.NOT_APPLICABLE, "Private IP skipped"),
                    AbuseIpDbResult.skipped(entry.ip(), LookupStatus.NOT_APPLICABLE, "Private IP skipped"),
                    LookupStatus.NOT_APPLICABLE, null,
                    LookupStatus.NOT_APPLICABLE, null,
                    nowIso, null
            );
        }

        if (!liveEnabled || airGapped) {
            LookupStatus status = airGapped ? LookupStatus.AIR_GAPPED : LookupStatus.DISABLED;
            String reason = airGapped ? "Air-gapped mode active" : "Offline test mode";
            return new IpEnrichment(
                    entry.ip(), entry.version(), false,
                    "SKIPPED", airGapped ? "AIR-GAPPED" : "OFFLINE", "--", reason, "N/A", reason, false,
                    new SpamhausResult(entry.ip(), false, false, status, List.of(), reason),
                    virusTotalService.checkIp(entry.ip(), true),
                    abuseIpDbService.checkIp(entry.ip(), true),
                    status, reason,
                    status, reason,
                    nowIso, null
            );
        }

        PtrOutcome ptr = resolvePtrCached(entry.ip());
        if (Thread.currentThread().isInterrupted()) {
            return abortedEnrichment(entry, "Lookup cancelled");
        }
        GeoOutcome geo = resolveGeoCached(entry.ip());
        if (Thread.currentThread().isInterrupted()) {
            return abortedEnrichment(entry, "Lookup cancelled");
        }

        SpamhausResult spamhaus = dnsForensicsService.checkSpamhausZen(entry.ip(), false);
        if (Thread.currentThread().isInterrupted()) {
            return abortedEnrichment(entry, "Lookup cancelled");
        }
        VirusTotalResult vt = virusTotalService.checkIp(entry.ip(), false);
        AbuseIpDbResult abuse = abuseIpDbService.checkIp(entry.ip(), false);

        boolean wasCached = ptr.cached() && (geo.cached() || !cleartextGeoIpEnabled);
        Long effectiveTtl = geo.ttlSeconds() != null ? geo.ttlSeconds() : ptr.ttlSeconds();
        String ts = geo.timestampUtc() != null ? geo.timestampUtc() : ptr.timestampUtc();

        return new IpEnrichment(
                entry.ip(), entry.version(), false,
                ptr.ptrRecord(), geo.country(), geo.countryCode(), geo.city(), geo.asn(), geo.isp(), wasCached,
                spamhaus, vt, abuse,
                ptr.status(), ptr.error(),
                geo.status(), geo.error(),
                ts != null ? ts : nowIso,
                effectiveTtl
        );
    }

    private IpEnrichment abortedEnrichment(IpEntry entry, String reason) {
        String nowIso = nowIsoUtc();
        return new IpEnrichment(
                entry.ip(), entry.version(), false,
                "TIMEOUT", "N/A", "--", reason, "N/A", reason, false,
                new SpamhausResult(entry.ip(), false, false, LookupStatus.LOOKUP_FAILED, List.of(), reason),
                VirusTotalResult.skipped("ip", entry.ip(), LookupStatus.LOOKUP_FAILED, reason),
                AbuseIpDbResult.skipped(entry.ip(), LookupStatus.LOOKUP_FAILED, reason),
                LookupStatus.LOOKUP_FAILED, reason,
                cleartextGeoIpEnabled ? LookupStatus.LOOKUP_FAILED : LookupStatus.DISABLED,
                cleartextGeoIpEnabled ? reason : CLEARTEXT_GEOIP_DISABLED_DETAIL,
                nowIso, null
        );
    }

    private PtrOutcome resolvePtrCached(String ip) {
        long nowMs = System.currentTimeMillis();
        CachedPtr cached = ptrCache.get(ip);
        if (cached != null) {
            if (nowMs < cached.expiresAtMillis()) {
                long remSec = Math.max(1L, (cached.expiresAtMillis() - nowMs) / 1000L);
                PtrOutcome o = cached.outcome();
                return new PtrOutcome(o.ptrRecord(), o.status(), o.error(), o.timestampUtc(), true, remSec);
            }
            ptrCache.remove(ip, cached);
        }

        String ts = nowIsoUtc();
        String arpa = toArpaName(ip);
        if (arpa == null) {
            return new PtrOutcome("NO PTR", LookupStatus.NOT_APPLICABLE, "Invalid IP literal for reverse DNS", ts, false, null);
        }

        try {
            String host = ptrResolver.resolvePtr(arpa);
            PtrOutcome out;
            if (host != null && !host.isBlank()) {
                String clean = host.trim();
                if (clean.endsWith(".")) {
                    clean = clean.substring(0, clean.length() - 1);
                }
                out = new PtrOutcome(clean, LookupStatus.CLEAN, null, ts, false, CACHE_TTL_MS / 1000L);
            } else {
                out = new PtrOutcome("NO PTR", LookupStatus.NO_RESULT, null, ts, false, CACHE_TTL_MS / 1000L);
            }
            if (ptrCache.size() >= MAX_CACHE_ENTRIES) {
                ptrCache.clear();
            }
            ptrCache.put(ip, new CachedPtr(out, System.currentTimeMillis() + CACHE_TTL_MS));
            return out;
        } catch (NameNotFoundException notFound) {
            PtrOutcome out = new PtrOutcome("NO PTR", LookupStatus.NO_RESULT, null, ts, false, CACHE_TTL_MS / 1000L);
            if (ptrCache.size() >= MAX_CACHE_ENTRIES) {
                ptrCache.clear();
            }
            ptrCache.put(ip, new CachedPtr(out, System.currentTimeMillis() + CACHE_TTL_MS));
            return out;
        } catch (Exception e) {
            boolean timeout = isTimeoutException(e);
            log.debug("Reverse DNS PTR lookup failed for {}: {}", ip, e.toString());
            return new PtrOutcome(
                    timeout ? "TIMEOUT" : "NO PTR",
                    timeout ? LookupStatus.TIMEOUT : LookupStatus.LOOKUP_FAILED,
                    (timeout ? "Reverse DNS PTR lookup timed out: " : "Reverse DNS PTR lookup failed: ") + shortError(e),
                    ts,
                    false,
                    null
            );
        }
    }

    private String queryJndiPtr(String arpa) throws Exception {
        DirContext ctx = null;
        try {
            Hashtable<String, String> env = new Hashtable<>();
            env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory");
            env.put("com.sun.jndi.dns.timeout.initial", "1800");
            env.put("com.sun.jndi.dns.timeout.retries", "1");
            ctx = new InitialDirContext(env);
            Attributes attrs = ctx.getAttributes(arpa, new String[]{"PTR"});
            Attribute ptrAttr = attrs.get("PTR");
            if (ptrAttr != null && ptrAttr.size() > 0) {
                return String.valueOf(ptrAttr.get(0)).trim();
            }
            return null;
        } finally {
            if (ctx != null) {
                try {
                    ctx.close();
                } catch (Exception e) {
                    log.debug("Failed to close JNDI DirContext: {}", e.toString());
                }
            }
        }
    }

    private GeoOutcome resolveGeoCached(String ip) {
        String ts = nowIsoUtc();
        if (!cleartextGeoIpEnabled) {
            return new GeoOutcome(
                    "N/A", "--", "N/A", "N/A", "N/A",
                    LookupStatus.DISABLED,
                    CLEARTEXT_GEOIP_DISABLED_DETAIL,
                    ts,
                    false,
                    null
            );
        }
        if (!IpAddressUtils.isIpLiteral(ip)) {
            return new GeoOutcome(
                    "N/A", "--", "N/A", "N/A", "N/A",
                    LookupStatus.NOT_APPLICABLE,
                    "Invalid IP literal",
                    ts,
                    false,
                    null
            );
        }

        long nowMs = System.currentTimeMillis();
        CachedGeo cached = geoCache.get(ip);
        if (cached != null) {
            if (nowMs < cached.expiresAtMillis()) {
                long remSec = Math.max(1L, (cached.expiresAtMillis() - nowMs) / 1000L);
                GeoOutcome o = cached.outcome();
                return new GeoOutcome(
                        o.country(), o.countryCode(), o.city(), o.asn(), o.isp(),
                        o.status(), o.error(), o.timestampUtc(), true, remSec
                );
            }
            geoCache.remove(ip, cached);
        }

        try {
            String encodedIp = URLEncoder.encode(ip.trim(), StandardCharsets.UTF_8);
            String url = "http://ip-api.com/json/" + encodedIp
                    + "?fields=status,message,country,countryCode,city,isp,org,as,asname";
            RawHttpReply response = geoHttpFetcher.fetch(url);
            if (response.statusCode() == 429) {
                return new GeoOutcome(
                        "N/A", "--", "N/A", "N/A", "N/A",
                        LookupStatus.RATE_LIMITED,
                        "GeoIP provider rate limit exceeded (HTTP 429)",
                        ts, false, null
                );
            }
            if (response.statusCode() == 200 && response.body() != null) {
                JsonNode node = objectMapper.readTree(response.body());
                String apiStatus = node.path("status").asText("");
                if ("success".equalsIgnoreCase(apiStatus)) {
                    String country = textOrDash(node.path("country").asText());
                    String cc = textOrDash(node.path("countryCode").asText());
                    String city = textOrDash(node.path("city").asText());
                    String asField = textOrDash(node.path("as").asText());
                    String isp = textOrDash(node.path("isp").asText());
                    String org = node.path("org").asText("");
                    String combinedIsp = (!org.isBlank() && !org.equalsIgnoreCase(isp)) ? isp + " / " + org : isp;
                    GeoOutcome out = new GeoOutcome(
                            country, cc, city, asField, combinedIsp,
                            LookupStatus.CLEAN, null, ts, false, CACHE_TTL_MS / 1000L
                    );
                    if (geoCache.size() >= MAX_CACHE_ENTRIES) {
                        geoCache.clear();
                    }
                    geoCache.put(ip, new CachedGeo(out, System.currentTimeMillis() + CACHE_TTL_MS));
                    return out;
                }
                String apiMsg = node.path("message").asText("No geolocation record returned");
                GeoOutcome noRes = new GeoOutcome(
                        "N/A", "--", "N/A", "N/A", "N/A",
                        LookupStatus.NO_RESULT, apiMsg, ts, false, CACHE_TTL_MS / 1000L
                );
                if (geoCache.size() >= MAX_CACHE_ENTRIES) {
                    geoCache.clear();
                }
                geoCache.put(ip, new CachedGeo(noRes, System.currentTimeMillis() + CACHE_TTL_MS));
                return noRes;
            }
            return new GeoOutcome(
                    "N/A", "--", "N/A", "N/A", "N/A",
                    LookupStatus.LOOKUP_FAILED,
                    "GeoIP lookup returned HTTP " + response.statusCode(),
                    ts, false, null
            );
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            log.debug("GeoIP lookup interrupted for {}", ip);
            return new GeoOutcome(
                    "N/A", "--", "N/A", "N/A", "N/A",
                    LookupStatus.LOOKUP_FAILED, "GeoIP lookup interrupted", ts, false, null
            );
        } catch (Exception e) {
            boolean timeout = isTimeoutException(e);
            log.debug("GeoIP lookup failed for {}: {}", ip, e.toString());
            return new GeoOutcome(
                    "N/A", "--", "N/A", "N/A", "N/A",
                    timeout ? LookupStatus.TIMEOUT : LookupStatus.LOOKUP_FAILED,
                    (timeout ? "GeoIP lookup timed out: " : "GeoIP lookup failed: ") + shortError(e),
                    ts, false, null
            );
        }
    }

    private RawHttpReply executeGeoHttpGet(String url) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofMillis(2500))
                .header("User-Agent", "EmailForensicsWorkbench/2.0")
                .GET()
                .build();
        HttpResponse<String> response = httpClient.send(request, BoundedHttpClientUtils.boundedString());
        return new RawHttpReply(response.statusCode(), response.body());
    }

    private String toArpaName(String ip) {
        if (ip == null || !IpAddressUtils.isIpLiteral(ip)) {
            return null;
        }
        if (ip.contains(".")) {
            String[] parts = ip.split("\\.");
            if (parts.length == 4) return parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0] + ".in-addr.arpa";
        } else if (ip.contains(":")) {
            try {
                byte[] raw = InetAddress.getByName(ip).getAddress();
                if (raw.length == 16) {
                    StringBuilder sb = new StringBuilder(72);
                    for (int i = raw.length - 1; i >= 0; i--) {
                        int v = raw[i] & 0xFF;
                        sb.append(Character.forDigit(v & 0x0F, 16)).append('.');
                        sb.append(Character.forDigit((v >>> 4) & 0x0F, 16)).append('.');
                    }
                    sb.append("ip6.arpa");
                    return sb.toString();
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private static boolean isTimeoutException(Throwable e) {
        Throwable cur = e;
        while (cur != null) {
            if (cur instanceof SocketTimeoutException || cur instanceof HttpTimeoutException) {
                return true;
            }
            String msg = cur.getMessage();
            if (msg != null && msg.toLowerCase(Locale.ROOT).contains("timed out")) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }

    private static String shortError(Throwable e) {
        String msg = e.getMessage();
        if (msg == null || msg.isBlank()) {
            return e.getClass().getSimpleName();
        }
        return msg.length() > 90 ? msg.substring(0, 90) + "..." : msg;
    }

    private static String nowIsoUtc() {
        return DateTimeFormatter.ISO_INSTANT.format(Instant.now());
    }

    private String textOrDash(String val) {
        return (val == null || val.isBlank()) ? "N/A" : val.trim();
    }
}
