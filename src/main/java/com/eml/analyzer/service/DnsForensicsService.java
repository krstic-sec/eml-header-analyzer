package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.DnsDkimKeyRecord;
import com.eml.analyzer.model.DnsDmarcRecord;
import com.eml.analyzer.model.DnsSpfRecord;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.model.SpamhausResult;
import com.eml.analyzer.util.DomainUtils;
import com.eml.analyzer.util.IpAddressUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import javax.naming.Context;
import javax.naming.NameNotFoundException;
import javax.naming.NamingEnumeration;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class DnsForensicsService {

    private static final Pattern DKIM_SELECTOR_PATTERN = Pattern.compile("(?i)(?:^|[;\\s])s\\s*=\\s*([^;\\s]+)");
    private static final Pattern DKIM_DOMAIN_PATTERN = Pattern.compile("(?i)(?:^|[;\\s])d\\s*=\\s*([^;\\s]+)");
    private static final Pattern TAG_PATTERN = Pattern.compile("(?i)(?:^|[;\\s])([a-z0-9]+)\\s*=\\s*([^;]+)");
    private static final Pattern SPF_ALL_PATTERN = Pattern.compile("(?i)([+~?-]all)\\b");

    private final Map<String, List<String>> recordCache = new ConcurrentHashMap<>();
    private final Map<String, SpamhausResult> spamhausCache = new ConcurrentHashMap<>();
    private final boolean liveEnabled;

    @Autowired
    public DnsForensicsService() {
        this(true);
    }

    public DnsForensicsService(boolean liveEnabled) {
        this.liveEnabled = liveEnabled;
    }

    public LiveDnsReport performLiveChecks(String fromDomain, List<String> dkimSignatureHeaders, boolean airGapped) {
        if (airGapped || !liveEnabled) {
            String msg = airGapped ? "Air-gapped mode: live DNS lookups skipped" : "Offline test mode";
            return new LiveDnsReport(
                    airGapped, fromDomain,
                    new DnsSpfRecord(fromDomain, false, null, null, "WARN", msg),
                    new DnsDmarcRecord(fromDomain != null ? "_dmarc." + fromDomain : null, false, null, "none", null, null, null, "WARN", msg),
                    List.of(), List.of(), false, false, null,
                    fromDomain != null ? "default._bimi." + fromDomain : null
            );
        }

        if (fromDomain == null || fromDomain.isBlank()) {
            return new LiveDnsReport(
                    false, null,
                    new DnsSpfRecord(null, false, null, null, "WARN", "From domain unavailable"),
                    new DnsDmarcRecord(null, false, null, "none", null, null, null, "WARN", "From domain unavailable"),
                    List.of(), List.of(), false, false, null, null
            );
        }

        DnsSpfRecord spf = lookupSpf(fromDomain);
        DnsDmarcRecord dmarc = lookupDmarc(fromDomain);
        List<DnsDkimKeyRecord> dkimKeys = lookupDkimKeys(dkimSignatureHeaders);
        List<String> mxRecords = lookupMxRecords(fromDomain);

        String bimiHost = "default._bimi." + fromDomain;
        String bimiRecord = lookupBimi(bimiHost, fromDomain);

        return new LiveDnsReport(false, fromDomain, spf, dmarc, dkimKeys, mxRecords, !mxRecords.isEmpty(), bimiRecord != null, bimiRecord, bimiHost);
    }

    public SpamhausResult checkSpamhausZen(String ip, boolean airGapped) {
        if (ip == null || ip.isBlank() || !ip.contains(".") || IpAddressUtils.isInternalIpv4(ip)) {
            return new SpamhausResult(ip, false, false, LookupStatus.NOT_APPLICABLE, List.of(), "Private or non-IPv4 address skipped");
        }
        if (airGapped) {
            return new SpamhausResult(ip, false, false, LookupStatus.AIR_GAPPED, List.of(), "Air-gapped mode active");
        }
        if (!liveEnabled) {
            return new SpamhausResult(ip, false, false, LookupStatus.DISABLED, List.of(), "Offline test mode");
        }

        SpamhausResult cached = spamhausCache.get(ip);
        if (cached != null) return cached;

        String[] parts = ip.split("\\.");
        if (parts.length != 4) {
            return new SpamhausResult(ip, false, false, LookupStatus.NOT_APPLICABLE, List.of(), "Invalid IPv4 format");
        }

        String query = parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0] + ".zen.spamhaus.org";
        try {
            List<String> aRecords = queryDnsRecords(query, "A");
            List<String> validListingCodes = new ArrayList<>();
            boolean resolverBlocked = false;
            for (String code : aRecords) {
                if (code.startsWith("127.0.0.")) validListingCodes.add(code);
                else if (code.startsWith("127.255.255.")) resolverBlocked = true;
            }
            boolean listed = !validListingCodes.isEmpty();
            LookupStatus status = listed ? LookupStatus.MALICIOUS
                    : (resolverBlocked ? LookupStatus.LOOKUP_FAILED : LookupStatus.CLEAN);
            String desc = listed
                    ? "LISTED_ON_SPAMHAUS (" + String.join(", ", validListingCodes) + ")"
                    : (resolverBlocked ? "Public DNS resolver blocked by Spamhaus policy (127.255.255.x)" : "Not listed on Spamhaus ZEN");
            SpamhausResult result = new SpamhausResult(ip, true, listed, status, validListingCodes, desc);
            spamhausCache.put(ip, result);
            return result;
        } catch (Exception e) {
            return new SpamhausResult(ip, true, false, LookupStatus.LOOKUP_FAILED, List.of(), "DNSBL lookup failed: " + shortError(e));
        }
    }

    public DnsSpfRecord lookupSpf(String domain) {
        try {
            List<String> txts = queryDnsRecords(domain, "TXT");
            for (String txt : txts) {
                if (txt.toLowerCase(Locale.ROOT).startsWith("v=spf1")) {
                    String allQualifier = extractSpfAll(txt);
                    String status = "+all".equalsIgnoreCase(allQualifier) ? "FAIL"
                            : ("?all".equalsIgnoreCase(allQualifier) || allQualifier == null ? "WARN" : "PASS");
                    return new DnsSpfRecord(domain, true, txt, allQualifier, status, null);
                }
            }
            return new DnsSpfRecord(domain, false, null, null, "WARN", "No v=spf1 TXT record published");
        } catch (Exception e) {
            return new DnsSpfRecord(domain, false, null, null, "WARN", "DNS lookup failed: " + shortError(e));
        }
    }

    public DnsDmarcRecord lookupDmarc(String domain) {
        String primaryHost = "_dmarc." + domain;
        String rootDomain = DomainUtils.extractRegistrableDomain(domain);
        List<String> hostsToTry = new ArrayList<>();
        hostsToTry.add(primaryHost);
        if (rootDomain != null && !rootDomain.equalsIgnoreCase(domain)) {
            hostsToTry.add("_dmarc." + rootDomain);
        }

        String lastError = null;
        for (String host : hostsToTry) {
            try {
                List<String> txts = queryDnsRecords(host, "TXT");
                for (String txt : txts) {
                    if (txt.toLowerCase(Locale.ROOT).startsWith("v=dmarc1")) {
                        String policy = extractTag(txt, "p");
                        String sp = extractTag(txt, "sp");
                        String pct = extractTag(txt, "pct");
                        String rua = extractTag(txt, "rua");
                        String normalizedPolicy = policy != null ? policy.toLowerCase(Locale.ROOT) : "none";
                        String status = ("reject".equals(normalizedPolicy) || "quarantine".equals(normalizedPolicy)) ? "PASS" : "WARN";
                        return new DnsDmarcRecord(host, true, txt, normalizedPolicy, sp, pct, rua, status, null);
                    }
                }
            } catch (Exception e) {
                lastError = shortError(e);
            }
        }

        return new DnsDmarcRecord(
                primaryHost, false, null, "none", null, null, null, "WARN",
                lastError != null ? "DNS lookup failed: " + lastError : "No v=DMARC1 TXT record published"
        );
    }

    public List<DnsDkimKeyRecord> lookupDkimKeys(List<String> dkimSignatureHeaders) {
        if (dkimSignatureHeaders == null || dkimSignatureHeaders.isEmpty()) return List.of();
        List<DnsDkimKeyRecord> results = new ArrayList<>();
        for (String header : dkimSignatureHeaders) {
            String selector = extractMatch(DKIM_SELECTOR_PATTERN, header);
            String domain = extractMatch(DKIM_DOMAIN_PATTERN, header);
            if (selector == null || domain == null) continue;
            String queryHost = selector + "._domainkey." + domain;
            try {
                List<String> txts = queryDnsRecords(queryHost, "TXT");
                String matched = txts.stream()
                        .filter(t -> t.toLowerCase(Locale.ROOT).contains("p=") || t.toLowerCase(Locale.ROOT).contains("v=dkim1"))
                        .findFirst()
                        .orElse(txts.isEmpty() ? null : txts.get(0));
                if (matched != null) {
                    String keyType = extractTag(matched, "k");
                    if (keyType == null) keyType = "rsa";
                    String pubKey = extractTag(matched, "p");
                    boolean hasPub = pubKey != null && !pubKey.isBlank();
                    String status = hasPub ? "PASS" : "FAIL";
                    String err = hasPub ? null : "DKIM public key revoked (empty p= tag)";
                    results.add(new DnsDkimKeyRecord(selector, domain, queryHost, true, matched, keyType, hasPub, status, err));
                } else {
                    results.add(new DnsDkimKeyRecord(selector, domain, queryHost, false, null, null, false, "FAIL", "No DKIM TXT public key found in DNS"));
                }
            } catch (Exception e) {
                results.add(new DnsDkimKeyRecord(selector, domain, queryHost, false, null, null, false, "FAIL", "DNS lookup failed: " + shortError(e)));
            }
        }
        return results;
    }

    public List<String> lookupMxRecords(String domain) {
        try {
            return queryDnsRecords(domain, "MX");
        } catch (Exception e) {
            return List.of();
        }
    }

    private String lookupBimi(String bimiHost, String domain) {
        List<String> hosts = new ArrayList<>();
        hosts.add(bimiHost);
        String root = DomainUtils.extractRegistrableDomain(domain);
        if (root != null && !root.equalsIgnoreCase(domain)) hosts.add("default._bimi." + root);
        for (String h : hosts) {
            try {
                for (String txt : queryDnsRecords(h, "TXT")) {
                    if (txt.toLowerCase(Locale.ROOT).startsWith("v=bimi1")) return txt;
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    public List<String> queryDnsRecords(String host, String type) throws Exception {
        String key = type + ":" + host.toLowerCase(Locale.ROOT);
        List<String> cached = recordCache.get(key);
        if (cached != null) return cached;

        List<String> records = new ArrayList<>();
        DirContext ctx = null;
        try {
            Hashtable<String, String> env = new Hashtable<>();
            env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory");
            env.put("com.sun.jndi.dns.timeout.initial", "2000");
            env.put("com.sun.jndi.dns.timeout.retries", "1");
            ctx = new InitialDirContext(env);
            Attributes attrs = ctx.getAttributes(host, new String[]{type});
            Attribute attr = attrs.get(type);
            if (attr != null) {
                NamingEnumeration<?> all = attr.getAll();
                while (all.hasMore()) {
                    String raw = String.valueOf(all.next());
                    records.add("TXT".equalsIgnoreCase(type) ? cleanTxtRecord(raw) : raw.trim());
                }
            }
            recordCache.put(key, List.copyOf(records));
            return records;
        } catch (NameNotFoundException e) {
            recordCache.put(key, List.of());
            return List.of();
        } finally {
            if (ctx != null) {
                try {
                    ctx.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private String cleanTxtRecord(String raw) {
        String trimmed = raw.trim();
        if (trimmed.contains("\" \"")) trimmed = trimmed.replace("\" \"", "");
        return trimmed.replaceAll("^\"|\"$", "").trim();
    }

    private String extractSpfAll(String spfRecord) {
        Matcher m = SPF_ALL_PATTERN.matcher(spfRecord);
        return m.find() ? m.group(1).toLowerCase(Locale.ROOT) : null;
    }

    private String extractTag(String record, String tagName) {
        Matcher m = TAG_PATTERN.matcher(record);
        while (m.find()) {
            if (m.group(1).equalsIgnoreCase(tagName)) return m.group(2).trim();
        }
        return null;
    }

    private String extractMatch(Pattern p, String text) {
        Matcher m = p.matcher(text);
        return m.find() ? m.group(1).trim() : null;
    }

    private String shortError(Exception e) {
        String msg = e.getMessage();
        if (msg == null || msg.isBlank()) return e.getClass().getSimpleName();
        return msg.length() > 90 ? msg.substring(0, 90) + "..." : msg;
    }
}
