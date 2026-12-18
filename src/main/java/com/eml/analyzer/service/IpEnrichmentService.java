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
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class IpEnrichmentService {

    private static final Logger log = LoggerFactory.getLogger(IpEnrichmentService.class);

    private static final int MAX_CACHE_ENTRIES = 1_024;

    private record BaseGeoPtr(String ptrRecord, String country, String countryCode, String city, String asn, String isp) {}

    private final Map<String, BaseGeoPtr> geoCache = new ConcurrentHashMap<>();
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final DnsForensicsService dnsForensicsService;
    private final VirusTotalService virusTotalService;
    private final AbuseIpDbService abuseIpDbService;
    private final boolean liveEnabled;

    @Autowired
    public IpEnrichmentService(
            ObjectMapper objectMapper,
            DnsForensicsService dnsForensicsService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService,
            @Value("${app.enrichment.live-enabled:true}") boolean liveEnabled
    ) {
        this.objectMapper = objectMapper;
        this.dnsForensicsService = dnsForensicsService;
        this.virusTotalService = virusTotalService;
        this.abuseIpDbService = abuseIpDbService;
        this.liveEnabled = liveEnabled;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(2000))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public IpEnrichmentService(
            ObjectMapper objectMapper,
            DnsForensicsService dnsForensicsService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService
    ) {
        this(objectMapper, dnsForensicsService, virusTotalService, abuseIpDbService, true);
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

    public IpEnrichment enrich(IpEntry entry, boolean airGapped) {
        if (entry == null) return null;
        if (entry.internal()) {
            return new IpEnrichment(
                    entry.ip(), entry.version(), true,
                    "internal.local", "INTERNAL", "--", "RFC1918 / Local", "PRIVATE", "Internal Network", true,
                    new SpamhausResult(entry.ip(), false, false, LookupStatus.NOT_APPLICABLE, List.of(), "Private IP skipped"),
                    VirusTotalResult.skipped("ip", entry.ip(), LookupStatus.NOT_APPLICABLE, "Private IP skipped"),
                    AbuseIpDbResult.skipped(entry.ip(), LookupStatus.NOT_APPLICABLE, "Private IP skipped")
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
                    abuseIpDbService.checkIp(entry.ip(), true)
            );
        }

        BaseGeoPtr base = geoCache.get(entry.ip());
        boolean wasCached = (base != null);
        if (base == null) {
            String ptr = lookupPtr(entry.ip());
            if (Thread.currentThread().isInterrupted()) {
                return abortedEnrichment(entry, "Lookup cancelled");
            }
            GeoData geo = lookupGeo(entry.ip());
            base = new BaseGeoPtr(ptr, geo.country(), geo.countryCode(), geo.city(), geo.asn(), geo.isp());
            if (!Thread.currentThread().isInterrupted()) {
                if (geoCache.size() >= MAX_CACHE_ENTRIES) geoCache.clear();
                geoCache.putIfAbsent(entry.ip(), base);
            }
        }
        if (Thread.currentThread().isInterrupted()) {
            return abortedEnrichment(entry, "Lookup cancelled");
        }

        SpamhausResult spamhaus = dnsForensicsService.checkSpamhausZen(entry.ip(), false);
        if (Thread.currentThread().isInterrupted()) {
            return abortedEnrichment(entry, "Lookup cancelled");
        }
        VirusTotalResult vt = virusTotalService.checkIp(entry.ip(), false);
        AbuseIpDbResult abuse = abuseIpDbService.checkIp(entry.ip(), false);

        return new IpEnrichment(
                entry.ip(), entry.version(), false,
                base.ptrRecord(), base.country(), base.countryCode(), base.city(), base.asn(), base.isp(), wasCached,
                spamhaus, vt, abuse
        );
    }

    private IpEnrichment abortedEnrichment(IpEntry entry, String reason) {
        return new IpEnrichment(
                entry.ip(), entry.version(), false,
                "TIMEOUT", "N/A", "--", reason, "N/A", reason, false,
                new SpamhausResult(entry.ip(), false, false, LookupStatus.LOOKUP_FAILED, List.of(), reason),
                VirusTotalResult.skipped("ip", entry.ip(), LookupStatus.LOOKUP_FAILED, reason),
                AbuseIpDbResult.skipped(entry.ip(), LookupStatus.LOOKUP_FAILED, reason)
        );
    }

    private String lookupPtr(String ip) {
        String arpa = toArpaName(ip);
        if (arpa != null) {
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
                    String host = String.valueOf(ptrAttr.get(0)).trim();
                    return host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
                }
            } catch (Exception e) {
                log.debug("JNDI PTR lookup failed for {}: {}", ip, e.toString());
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
        return "NO PTR";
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

    private record GeoData(String country, String countryCode, String city, String asn, String isp) {}

    private GeoData lookupGeo(String ip) {
        if (!IpAddressUtils.isIpLiteral(ip)) {
            return new GeoData("N/A", "--", "N/A", "N/A", "N/A");
        }
        try {
            String encodedIp = URLEncoder.encode(ip.trim(), StandardCharsets.UTF_8);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("http://ip-api.com/json/" + encodedIp + "?fields=status,country,countryCode,city,isp,org,as,asname"))
                    .timeout(Duration.ofMillis(2500))
                    .header("User-Agent", "EmailForensicsWorkbench/2.0")
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request, BoundedHttpClientUtils.boundedString());
            if (response.statusCode() == 200 && response.body() != null) {
                JsonNode node = objectMapper.readTree(response.body());
                if ("success".equalsIgnoreCase(node.path("status").asText())) {
                    String country = textOrDash(node.path("country").asText());
                    String cc = textOrDash(node.path("countryCode").asText());
                    String city = textOrDash(node.path("city").asText());
                    String asField = textOrDash(node.path("as").asText());
                    String isp = textOrDash(node.path("isp").asText());
                    String org = node.path("org").asText("");
                    String combinedIsp = (!org.isBlank() && !org.equalsIgnoreCase(isp)) ? isp + " / " + org : isp;
                    return new GeoData(country, cc, city, asField, combinedIsp);
                }
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            log.debug("GeoIP lookup interrupted for {}", ip);
        } catch (Exception e) {
            log.debug("GeoIP lookup failed for {}: {}", ip, e.toString());
        }
        return new GeoData("N/A", "--", "N/A", "N/A", "N/A");
    }

    private String textOrDash(String val) {
        return (val == null || val.isBlank()) ? "N/A" : val.trim();
    }
}
