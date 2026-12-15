package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.SpamhausResult;
import com.eml.analyzer.model.VirusTotalResult;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import javax.naming.Context;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class IpEnrichmentService {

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
            AbuseIpDbService abuseIpDbService
    ) {
        this(objectMapper, dnsForensicsService, virusTotalService, abuseIpDbService, true);
    }

    public IpEnrichmentService(
            ObjectMapper objectMapper,
            DnsForensicsService dnsForensicsService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService,
            boolean liveEnabled
    ) {
        this.objectMapper = objectMapper;
        this.dnsForensicsService = dnsForensicsService;
        this.virusTotalService = virusTotalService;
        this.abuseIpDbService = abuseIpDbService;
        this.liveEnabled = liveEnabled;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(2000))
                .build();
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

        boolean wasCached = geoCache.containsKey(entry.ip());
        BaseGeoPtr base = geoCache.computeIfAbsent(entry.ip(), ip -> {
            String ptr = lookupPtr(ip);
            GeoData geo = lookupGeo(ip);
            return new BaseGeoPtr(ptr, geo.country(), geo.countryCode(), geo.city(), geo.asn(), geo.isp());
        });

        SpamhausResult spamhaus = dnsForensicsService.checkSpamhausZen(entry.ip(), false);
        VirusTotalResult vt = virusTotalService.checkIp(entry.ip(), false);
        AbuseIpDbResult abuse = abuseIpDbService.checkIp(entry.ip(), false);

        return new IpEnrichment(
                entry.ip(), entry.version(), false,
                base.ptrRecord(), base.country(), base.countryCode(), base.city(), base.asn(), base.isp(), wasCached,
                spamhaus, vt, abuse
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
            } catch (Exception ignored) {
            } finally {
                if (ctx != null) {
                    try {
                        ctx.close();
                    } catch (Exception ignored) {
                    }
                }
            }
        }
        try {
            InetAddress addr = InetAddress.getByName(ip);
            String canonical = addr.getCanonicalHostName();
            if (canonical != null && !canonical.equals(ip)) return canonical;
        } catch (Exception ignored) {
        }
        return "NO PTR";
    }

    private String toArpaName(String ip) {
        if (ip.contains(".")) {
            String[] parts = ip.split("\\.");
            if (parts.length == 4) return parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0] + ".in-addr.arpa";
        }
        return null;
    }

    private record GeoData(String country, String countryCode, String city, String asn, String isp) {}

    private GeoData lookupGeo(String ip) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("http://ip-api.com/json/" + ip + "?fields=status,country,countryCode,city,isp,org,as,asname"))
                    .timeout(Duration.ofMillis(2500))
                    .header("User-Agent", "EmailForensicsWorkbench/2.0")
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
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
        } catch (Exception ignored) {
        }
        return new GeoData("N/A", "--", "N/A", "N/A", "N/A");
    }

    private String textOrDash(String val) {
        return (val == null || val.isBlank()) ? "N/A" : val.trim();
    }
}
