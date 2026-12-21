package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.DnsDkimKeyRecord;
import com.eml.analyzer.model.DnsDmarcRecord;
import com.eml.analyzer.model.DnsSpfRecord;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.model.SpamhausResult;
import com.eml.analyzer.util.DomainUtils;
import com.eml.analyzer.util.IpAddressUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.naming.Context;
import javax.naming.NameNotFoundException;
import javax.naming.NamingEnumeration;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.net.IDN;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * DNS Forensics &amp; Protocol Policy Engine:
 * - RFC 7208 SPF discovery &amp; recursive mechanism evaluation ({@code ip4}, {@code ip6}, {@code a}, {@code mx},
 *   {@code include}, {@code redirect=}, {@code all}) with strict 10-DNS-lookup limit, per-MX 10-target cap,
 *   cycle detection, multiple-record {@code permerror}, and explicit unsupported-mechanism/macro reporting.
 * - RFC 7489 DMARC policy discovery ({@code _dmarc.<domain>} with organizational domain fallback, {@code p=},
 *   {@code sp=}, {@code adkim=}, {@code aspf=}, multiple-record rejection, never conflated with message pass/fail).
 * - RFC 6376 / RFC 8617 DKIM &amp; ARC public key retrieval distinguishing {@code KEY_PRESENT}, {@code KEY_REVOKED},
 *   {@code KEY_NOT_FOUND}, and {@code LOOKUP_FAILED}.
 */
@Service
public class DnsForensicsService {

    private static final Logger log = LoggerFactory.getLogger(DnsForensicsService.class);

    public static final int SPF_MAX_DNS_LOOKUPS = 10;
    public static final int SPF_MAX_MX_TARGETS = 10;
    public static final int SPF_MAX_RECURSION_DEPTH = 12;

    private static final int MAX_CACHE_ENTRIES = 1_024;
    public static final long CACHE_TTL_MS = 300_000L;

    private record CachedDnsRecords(List<String> records, long expiresAtMillis) {}
    private record CachedSpamhaus(SpamhausResult result, long expiresAtMillis) {}

    private static final Pattern SAFE_DNS_QNAME = Pattern.compile(
            "^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)+$"
    );
    private static final Pattern TAG_PATTERN = Pattern.compile("(?is)(?:^|;)\\s*([a-z0-9_]+)\\s*=\\s*([^;]*)");
    private static final Pattern SPF_VERSION_PREFIX = Pattern.compile("(?i)^v=spf1(?:\\s+.*)?$");
    private static final Pattern DMARC_VERSION_PREFIX = Pattern.compile("(?is)^\\s*v\\s*=\\s*DMARC1\\s*(?:;.*)?$");
    private static final Pattern SPF_ALL_PATTERN = Pattern.compile("(?i)(?:^|\\s)([+~?-]?all)(?:\\s|$)");
    private static final Pattern SPF_MACRO_PATTERN = Pattern.compile("%(?:\\{[^}]*\\}|%|_|-)");

    @FunctionalInterface
    public interface DnsRecordResolver {
        List<String> query(String host, String type) throws Exception;
    }

    private final Map<String, CachedDnsRecords> recordCache = new ConcurrentHashMap<>();
    private final Map<String, CachedSpamhaus> spamhausCache = new ConcurrentHashMap<>();
    private final DnsRecordResolver resolver;
    private final boolean liveEnabled;

    @Autowired
    public DnsForensicsService(@Value("${app.enrichment.live-enabled:true}") boolean liveEnabled) {
        this.liveEnabled = liveEnabled;
        this.resolver = this::queryJndiDnsRecords;
    }

    public DnsForensicsService() {
        this(true);
    }

    public DnsForensicsService(DnsRecordResolver customResolver, boolean liveEnabled) {
        this.resolver = Objects.requireNonNull(customResolver, "customResolver");
        this.liveEnabled = liveEnabled;
    }

    public LiveDnsReport performLiveChecks(String fromDomain, List<String> dkimSignatureHeaders, boolean airGapped) {
        return performLiveChecks(fromDomain, fromDomain, null, dkimSignatureHeaders, airGapped);
    }

    public LiveDnsReport performLiveChecks(
            String fromDomain,
            String spfIdentityDomain,
            String clientIp,
            List<String> signatureHeaders,
            boolean airGapped
    ) {
        String effectiveSpfDomain = (spfIdentityDomain != null && !spfIdentityDomain.isBlank())
                ? spfIdentityDomain : fromDomain;

        if (airGapped || !liveEnabled) {
            String msg = airGapped ? "Air-gapped mode: live DNS lookups skipped" : "Offline test mode";
            String discStatus = airGapped ? "AIR_GAPPED" : "DISABLED";
            return new LiveDnsReport(
                    airGapped, fromDomain,
                    new DnsSpfRecord(effectiveSpfDomain, false, null, null, "WARN", msg,
                            effectiveSpfDomain, clientIp, discStatus, null, 0, List.of(), msg),
                    new DnsDmarcRecord(fromDomain != null ? "_dmarc." + fromDomain : null, false, null, "none", null, null, null,
                            discStatus, msg, "r", "r", false),
                    List.of(), List.of(), false, false, null,
                    fromDomain != null ? "default._bimi." + fromDomain : null
            );
        }

        if ((fromDomain == null || fromDomain.isBlank()) && (effectiveSpfDomain == null || effectiveSpfDomain.isBlank())) {
            return new LiveDnsReport(
                    false, null,
                    new DnsSpfRecord(null, false, null, null, "WARN", "Sender domain unavailable",
                            null, clientIp, "NONE", null, 0, List.of(), "Sender domain unavailable"),
                    new DnsDmarcRecord(null, false, null, "none", null, null, null, "NOT_PUBLISHED",
                            "From domain unavailable", "r", "r", false),
                    List.of(), List.of(), false, false, null, null
            );
        }

        DnsSpfRecord spf = evaluateSpf(effectiveSpfDomain, clientIp);
        DnsDmarcRecord dmarc = (fromDomain != null && !fromDomain.isBlank())
                ? lookupDmarc(fromDomain)
                : new DnsDmarcRecord(null, false, null, "none", null, null, null, "NOT_PUBLISHED", "From domain unavailable", "r", "r", false);
        List<DnsDkimKeyRecord> dkimKeys = lookupDkimKeys(signatureHeaders);
        List<String> mxRecords = (fromDomain != null && !fromDomain.isBlank()) ? lookupMxRecords(fromDomain) : List.of();

        String bimiHost = (fromDomain != null && !fromDomain.isBlank()) ? "default._bimi." + fromDomain : null;
        String bimiRecord = bimiHost != null ? lookupBimi(bimiHost, fromDomain) : null;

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

        CachedSpamhaus cachedItem = spamhausCache.get(ip);
        long nowMs = System.currentTimeMillis();
        if (cachedItem != null) {
            if (nowMs < cachedItem.expiresAtMillis()) {
                return cachedItem.result().asCachedHit((cachedItem.expiresAtMillis() - nowMs) / 1000L);
            }
            spamhausCache.remove(ip, cachedItem);
        }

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
            String ts = java.time.format.DateTimeFormatter.ISO_INSTANT.format(java.time.Instant.now());
            SpamhausResult result = new SpamhausResult(ip, true, listed, status, validListingCodes, desc,
                    ts, false, status.isCompletedTelemetry() ? CACHE_TTL_MS / 1000L : null);
            if (status.isCompletedTelemetry()) {
                if (spamhausCache.size() >= MAX_CACHE_ENTRIES) spamhausCache.clear();
                spamhausCache.put(ip, new CachedSpamhaus(result, System.currentTimeMillis() + CACHE_TTL_MS));
            }
            return result;
        } catch (Exception e) {
            boolean timedOut = isTimeoutException(e);
            return new SpamhausResult(ip, true, false,
                    timedOut ? LookupStatus.TIMEOUT : LookupStatus.LOOKUP_FAILED,
                    List.of(), (timedOut ? "DNSBL lookup timed out: " : "DNSBL lookup failed: ") + shortError(e));
        }
    }

    // =========================================================================
    // RFC 7208 SPF DISCOVERY & RECURSIVE MECHANISM EVALUATION
    // =========================================================================

    public DnsSpfRecord lookupSpf(String domain) {
        return evaluateSpf(domain, null);
    }

    public DnsSpfRecord evaluateSpf(String domain, String clientIp) {
        String normalizedDomain = normalizeAsciiDomain(domain);
        if (normalizedDomain == null) {
            String rawErr = "Rejected unsafe DNS query name.";
            return new DnsSpfRecord(domain, false, null, null, "WARN", rawErr,
                    domain, clientIp, "NONE", null, 0, List.of(), rawErr);
        }

        InetAddress parsedClientIp = null;
        if (clientIp != null && !clientIp.isBlank() && IpAddressUtils.isIpLiteral(clientIp)) {
            try {
                parsedClientIp = InetAddress.getByName(clientIp.trim());
            } catch (Exception ignored) {
            }
        }

        SpfContext ctx = new SpfContext(parsedClientIp);
        SpfOutcome outcome = evaluateSpfDomainRecursive(normalizedDomain, ctx, 0, true);

        String topRecord = ctx.topLevelRecord;
        boolean found = topRecord != null;
        String allQual = topRecord != null ? extractSpfAll(topRecord) : null;

        String policyStatus;
        if ("PERMERROR".equals(outcome.result)) {
            policyStatus = "FAIL";
        } else if ("TEMPERROR".equals(outcome.result) || !found) {
            policyStatus = "WARN";
        } else if ("+all".equalsIgnoreCase(allQual) || "all".equalsIgnoreCase(allQual)) {
            policyStatus = "FAIL";
        } else if ("?all".equalsIgnoreCase(allQual) || allQual == null) {
            policyStatus = "WARN";
        } else {
            policyStatus = "PASS";
        }

        String evalResult = (parsedClientIp == null && found && !"PERMERROR".equals(outcome.result) && !"TEMPERROR".equals(outcome.result))
                ? (ctx.unsupported.isEmpty() ? "POLICY_ONLY" : "INCOMPLETE")
                : outcome.result;

        String errorField = (!found || "PERMERROR".equals(outcome.result) || "TEMPERROR".equals(outcome.result))
                ? outcome.note : null;

        return new DnsSpfRecord(
                normalizedDomain,
                found,
                topRecord,
                allQual,
                policyStatus,
                errorField,
                normalizedDomain,
                parsedClientIp != null ? clientIp.trim() : null,
                evalResult,
                outcome.matchedMechanism,
                ctx.dnsMechanismLookups,
                List.copyOf(ctx.unsupported),
                outcome.note
        );
    }

    private static final class SpfContext {
        final InetAddress clientIp;
        final Set<String> activeStack = new LinkedHashSet<>();
        final List<String> unsupported = new ArrayList<>();
        String topLevelRecord = null;
        int dnsMechanismLookups = 0;

        SpfContext(InetAddress clientIp) {
            this.clientIp = clientIp;
        }

        boolean consumeDnsLookupSlot() {
            dnsMechanismLookups++;
            return dnsMechanismLookups <= SPF_MAX_DNS_LOOKUPS;
        }
    }

    private record SpfOutcome(String result, String matchedMechanism, String note) {}

    private SpfOutcome evaluateSpfDomainRecursive(String domain, SpfContext ctx, int depth, boolean isTopLevel) {
        if (depth > SPF_MAX_RECURSION_DEPTH) {
            return new SpfOutcome("PERMERROR", null, "SPF recursion depth exceeded safety bound (" + SPF_MAX_RECURSION_DEPTH + ")");
        }
        String lowerDom = domain.toLowerCase(Locale.ROOT);
        if (!ctx.activeStack.add(lowerDom)) {
            return new SpfOutcome("PERMERROR", null, "SPF circular reference detected involving " + lowerDom);
        }

        try {
            List<String> txts;
            try {
                txts = queryDnsRecords(lowerDom, "TXT");
            } catch (Exception e) {
                return new SpfOutcome("TEMPERROR", null, "DNS lookup failed: " + shortError(e));
            }

            List<String> spfRecords = new ArrayList<>();
            for (String txt : txts) {
                if (txt != null && SPF_VERSION_PREFIX.matcher(txt.trim()).matches()) {
                    spfRecords.add(txt.trim());
                }
            }
            if (spfRecords.isEmpty()) {
                return new SpfOutcome("NONE", null, "No v=spf1 TXT record published for " + lowerDom);
            }
            if (spfRecords.size() > 1) {
                if (isTopLevel) ctx.topLevelRecord = String.join(" | ", spfRecords);
                return new SpfOutcome("PERMERROR", null,
                        "Multiple (" + spfRecords.size() + ") v=spf1 TXT records published for " + lowerDom + " (RFC 7208 §4.5 permerror)");
            }

            String spf = spfRecords.get(0);
            if (isTopLevel) {
                ctx.topLevelRecord = spf;
            }

            String[] tokens = spf.split("\\s+");
            String redirectTarget = null;
            boolean sawExp = false;
            boolean sawAll = false;
            boolean sawIncompleteBeforeMatch = false;

            // First pass: scan syntax / duplicate modifiers per RFC 7208 §6
            for (int i = 1; i < tokens.length; i++) {
                String tok = tokens[i].trim();
                if (tok.isEmpty()) continue;
                String tokLower = tok.toLowerCase(Locale.ROOT);
                if (tokLower.startsWith("redirect=")) {
                    if (redirectTarget != null) {
                        return new SpfOutcome("PERMERROR", tok, "Duplicate redirect= modifier in SPF record (RFC 7208 §6.1)");
                    }
                    redirectTarget = tok.substring("redirect=".length()).trim();
                    if (redirectTarget.isEmpty()) {
                        return new SpfOutcome("PERMERROR", tok, "Empty redirect= target in SPF record");
                    }
                } else if (tokLower.startsWith("exp=")) {
                    if (sawExp) {
                        return new SpfOutcome("PERMERROR", tok, "Duplicate exp= modifier in SPF record (RFC 7208 §6.2)");
                    }
                    sawExp = true;
                }
            }

            // Second pass: left-to-right mechanism evaluation
            for (int i = 1; i < tokens.length; i++) {
                String tok = tokens[i].trim();
                if (tok.isEmpty()) continue;
                String tokLower = tok.toLowerCase(Locale.ROOT);

                if (tokLower.startsWith("redirect=") || tokLower.startsWith("exp=")) {
                    continue;
                }

                // Unknown modifier (name=value without leading qualifier)
                if (tok.indexOf('=') > 0 && "+-~?".indexOf(tok.charAt(0)) < 0 && !tokLower.contains(":")) {
                    // RFC 7208 §6: unrecognized modifiers MUST be ignored
                    continue;
                }

                char qual = '+';
                String body = tok;
                if ("+-~?".indexOf(tok.charAt(0)) >= 0) {
                    qual = tok.charAt(0);
                    body = tok.substring(1);
                }
                if (body.isEmpty()) {
                    return new SpfOutcome("PERMERROR", tok, "Malformed empty SPF mechanism token: " + tok);
                }

                if (SPF_MACRO_PATTERN.matcher(body).find()) {
                    String mechLower = body.toLowerCase(Locale.ROOT);
                    if (mechLower.startsWith("include:") || mechLower.startsWith("a") || mechLower.startsWith("mx")
                            || mechLower.startsWith("exists:") || mechLower.startsWith("ptr")) {
                        if (!ctx.consumeDnsLookupSlot()) {
                            return new SpfOutcome("PERMERROR", tok, "SPF exceeded maximum of 10 DNS-querying mechanisms (RFC 7208 §4.6.4)");
                        }
                    }
                    ctx.unsupported.add(tok);
                    sawIncompleteBeforeMatch = true;
                    continue;
                }

                String bodyLower = body.toLowerCase(Locale.ROOT);

                if (bodyLower.equals("all")) {
                    sawAll = true;
                    if (ctx.clientIp == null) {
                        continue;
                    }
                    if (sawIncompleteBeforeMatch) {
                        return new SpfOutcome("INCOMPLETE", tok,
                                "SPF reached '" + tok + "' after unverified macro/unsupported mechanism: " + String.join(", ", ctx.unsupported));
                    }
                    return new SpfOutcome(qualifierToResult(qual), tok,
                            "Matched catch-all mechanism '" + tok + "' on " + lowerDom);
                }

                if (bodyLower.startsWith("ip4:") || bodyLower.startsWith("ip4/")) {
                    if (bodyLower.startsWith("ip4/")) {
                        return new SpfOutcome("PERMERROR", tok, "Invalid ip4 syntax (missing address): " + tok);
                    }
                    String spec = body.substring(4);
                    Boolean match = matchIpMechanism(ctx.clientIp, spec, true);
                    if (match == null) {
                        return new SpfOutcome("PERMERROR", tok, "Malformed ip4 CIDR mechanism: " + tok);
                    }
                    if (Boolean.TRUE.equals(match)) {
                        return new SpfOutcome(qualifierToResult(qual), tok,
                                "Client IP matched '" + tok + "' in " + lowerDom);
                    }
                    continue;
                }

                if (bodyLower.startsWith("ip6:") || bodyLower.startsWith("ip6/")) {
                    if (bodyLower.startsWith("ip6/")) {
                        return new SpfOutcome("PERMERROR", tok, "Invalid ip6 syntax (missing address): " + tok);
                    }
                    String spec = body.substring(4);
                    Boolean match = matchIpMechanism(ctx.clientIp, spec, false);
                    if (match == null) {
                        return new SpfOutcome("PERMERROR", tok, "Malformed ip6 CIDR mechanism: " + tok);
                    }
                    if (Boolean.TRUE.equals(match)) {
                        return new SpfOutcome(qualifierToResult(qual), tok,
                                "Client IP matched '" + tok + "' in " + lowerDom);
                    }
                    continue;
                }

                if (bodyLower.startsWith("include:")) {
                    if (!ctx.consumeDnsLookupSlot()) {
                        return new SpfOutcome("PERMERROR", tok,
                                "SPF exceeded maximum of 10 DNS-querying mechanisms at '" + tok + "' (RFC 7208 §4.6.4)");
                    }
                    String target = normalizeAsciiDomain(body.substring("include:".length()));
                    if (target == null) {
                        return new SpfOutcome("PERMERROR", tok, "Invalid domain in SPF include mechanism: " + tok);
                    }
                    SpfOutcome sub = evaluateSpfDomainRecursive(target, ctx, depth + 1, false);
                    switch (sub.result) {
                        case "PASS" -> {
                            if (ctx.clientIp != null) {
                                return new SpfOutcome(qualifierToResult(qual), tok + " (" + sub.matchedMechanism + ")",
                                        "Matched via " + tok + " -> " + sub.note);
                            }
                        }
                        case "FAIL", "SOFTFAIL", "NEUTRAL", "POLICY_ONLY" -> {
                            // RFC 7208 §5.2: inner non-pass does not match include; continue evaluating parent
                        }
                        case "TEMPERROR" -> {
                            return sub;
                        }
                        case "PERMERROR", "NONE" -> {
                            // RFC 7208 §5.2: included domain returning NONE or PERMERROR causes outer PERMERROR
                            return new SpfOutcome("PERMERROR", tok,
                                    "Included domain " + target + " returned " + sub.result + ": " + sub.note);
                        }
                        case "INCOMPLETE" -> sawIncompleteBeforeMatch = true;
                    }
                    continue;
                }

                if (bodyLower.equals("a") || bodyLower.startsWith("a:") || bodyLower.startsWith("a/")) {
                    if (!ctx.consumeDnsLookupSlot()) {
                        return new SpfOutcome("PERMERROR", tok,
                                "SPF exceeded maximum of 10 DNS-querying mechanisms at '" + tok + "' (RFC 7208 §4.6.4)");
                    }
                    HostAndDualCidr parsed = parseHostAndDualCidr(body.substring(1), lowerDom);
                    if (parsed == null) {
                        return new SpfOutcome("PERMERROR", tok, "Malformed 'a' mechanism syntax: " + tok);
                    }
                    if (ctx.clientIp != null) {
                        boolean wantV6 = ctx.clientIp.getAddress().length == 16;
                        List<String> recs;
                        try {
                            recs = queryDnsRecords(parsed.host, wantV6 ? "AAAA" : "A");
                        } catch (Exception e) {
                            return new SpfOutcome("TEMPERROR", tok, "DNS lookup failed on " + tok + ": " + shortError(e));
                        }
                        int prefix = wantV6 ? parsed.v6Prefix : parsed.v4Prefix;
                        for (String ipStr : recs) {
                            if (cidrMatches(ctx.clientIp, ipStr, prefix, !wantV6)) {
                                return new SpfOutcome(qualifierToResult(qual), tok,
                                        "Client IP matched " + tok + " (" + ipStr + "/" + prefix + ")");
                            }
                        }
                    }
                    continue;
                }

                if (bodyLower.equals("mx") || bodyLower.startsWith("mx:") || bodyLower.startsWith("mx/")) {
                    if (!ctx.consumeDnsLookupSlot()) {
                        return new SpfOutcome("PERMERROR", tok,
                                "SPF exceeded maximum of 10 DNS-querying mechanisms at '" + tok + "' (RFC 7208 §4.6.4)");
                    }
                    HostAndDualCidr parsed = parseHostAndDualCidr(body.substring(2), lowerDom);
                    if (parsed == null) {
                        return new SpfOutcome("PERMERROR", tok, "Malformed 'mx' mechanism syntax: " + tok);
                    }
                    List<String> mxRaw;
                    try {
                        mxRaw = queryDnsRecords(parsed.host, "MX");
                    } catch (Exception e) {
                        return new SpfOutcome("TEMPERROR", tok, "DNS MX lookup failed on " + tok + ": " + shortError(e));
                    }
                    if (mxRaw.size() > SPF_MAX_MX_TARGETS) {
                        return new SpfOutcome("PERMERROR", tok,
                                "MX mechanism exceeded RFC 7208 §4.6.4 10-target limit (" + mxRaw.size() + " MX hosts)");
                    }
                    if (ctx.clientIp != null) {
                        boolean wantV6 = ctx.clientIp.getAddress().length == 16;
                        int prefix = wantV6 ? parsed.v6Prefix : parsed.v4Prefix;
                        int mxLookups = 0;
                        for (String mxEntry : mxRaw) {
                            String exch = extractMxHostname(mxEntry);
                            if (exch == null) continue;
                            mxLookups++;
                            if (mxLookups > SPF_MAX_MX_TARGETS) {
                                return new SpfOutcome("PERMERROR", tok, "MX mechanism exceeded 10 A/AAAA target lookups");
                            }
                            List<String> ips;
                            try {
                                ips = queryDnsRecords(exch, wantV6 ? "AAAA" : "A");
                            } catch (Exception e) {
                                return new SpfOutcome("TEMPERROR", tok, "DNS lookup failed for MX target " + exch + ": " + shortError(e));
                            }
                            for (String ipStr : ips) {
                                if (cidrMatches(ctx.clientIp, ipStr, prefix, !wantV6)) {
                                    return new SpfOutcome(qualifierToResult(qual), tok,
                                            "Client IP matched MX host " + exch + " (" + ipStr + "/" + prefix + ")");
                                }
                            }
                        }
                    }
                    continue;
                }

                if (bodyLower.equals("ptr") || bodyLower.startsWith("ptr:") || bodyLower.startsWith("exists:")) {
                    if (!ctx.consumeDnsLookupSlot()) {
                        return new SpfOutcome("PERMERROR", tok,
                                "SPF exceeded maximum of 10 DNS-querying mechanisms at '" + tok + "' (RFC 7208 §4.6.4)");
                    }
                    ctx.unsupported.add(tok);
                    sawIncompleteBeforeMatch = true;
                    continue;
                }

                // Any unrecognized mechanism name is a syntax PERMERROR under RFC 7208 §4.6.1 / §5
                return new SpfOutcome("PERMERROR", tok, "Unrecognized or invalid SPF mechanism: " + tok);
            }

            // RFC 7208 §6.1: redirect= is evaluated ONLY when no mechanism matched AND 'all' did NOT appear
            if (redirectTarget != null && !sawAll) {
                if (SPF_MACRO_PATTERN.matcher(redirectTarget).find()) {
                    if (!ctx.consumeDnsLookupSlot()) {
                        return new SpfOutcome("PERMERROR", "redirect=" + redirectTarget,
                                "SPF exceeded maximum of 10 DNS-querying mechanisms at redirect=");
                    }
                    ctx.unsupported.add("redirect=" + redirectTarget);
                    return new SpfOutcome("INCOMPLETE", "redirect=" + redirectTarget,
                            "Unsupported macro in redirect=" + redirectTarget);
                }
                if (!ctx.consumeDnsLookupSlot()) {
                    return new SpfOutcome("PERMERROR", "redirect=" + redirectTarget,
                            "SPF exceeded maximum of 10 DNS-querying mechanisms at redirect= (RFC 7208 §4.6.4)");
                }
                String redirDom = normalizeAsciiDomain(redirectTarget);
                if (redirDom == null) {
                    return new SpfOutcome("PERMERROR", "redirect=" + redirectTarget,
                            "Invalid target domain in redirect=" + redirectTarget);
                }
                SpfOutcome redirOut = evaluateSpfDomainRecursive(redirDom, ctx, depth + 1, false);
                if ("NONE".equals(redirOut.result)) {
                    // RFC 7208 §6.1: redirect target with no SPF record MUST return PERMERROR
                    return new SpfOutcome("PERMERROR", "redirect=" + redirDom,
                            "Redirect target " + redirDom + " publishes no v=spf1 record (RFC 7208 §6.1)");
                }
                return redirOut;
            }

            if (sawIncompleteBeforeMatch) {
                return new SpfOutcome("INCOMPLETE", null,
                        "SPF evaluation incomplete due to unsupported mechanism/macro: " + String.join(", ", ctx.unsupported));
            }
            if (ctx.clientIp == null) {
                return new SpfOutcome("POLICY_ONLY", null,
                        "SPF policy parsed (" + ctx.dnsMechanismLookups + "/10 DNS lookups); no connecting client IP available for evaluation");
            }
            return new SpfOutcome("NEUTRAL", null,
                    "No SPF mechanism matched client IP on " + lowerDom + "; default RFC 7208 §4.7 result is neutral");
        } finally {
            ctx.activeStack.remove(lowerDom);
        }
    }

    private static String qualifierToResult(char q) {
        return switch (q) {
            case '-' -> "FAIL";
            case '~' -> "SOFTFAIL";
            case '?' -> "NEUTRAL";
            default -> "PASS";
        };
    }

    private record HostAndDualCidr(String host, int v4Prefix, int v6Prefix) {}

    private static HostAndDualCidr parseHostAndDualCidr(String suffix, String defaultHost) {
        String rem = suffix != null ? suffix.trim() : "";
        String host = defaultHost;
        int v4 = 32;
        int v6 = 128;

        if (rem.startsWith(":")) {
            rem = rem.substring(1);
            int slash = rem.indexOf('/');
            String domPart = slash >= 0 ? rem.substring(0, slash) : rem;
            host = normalizeAsciiDomain(domPart);
            if (host == null) return null;
            rem = slash >= 0 ? rem.substring(slash) : "";
        }

        if (!rem.isEmpty()) {
            if (!rem.startsWith("/")) return null;
            int dbl = rem.indexOf("//");
            if (dbl == 0) {
                Integer p6 = parsePrefix(rem.substring(2), 128);
                if (p6 == null) return null;
                v6 = p6;
            } else if (dbl > 0) {
                Integer p4 = parsePrefix(rem.substring(1, dbl), 32);
                Integer p6 = parsePrefix(rem.substring(dbl + 2), 128);
                if (p4 == null || p6 == null) return null;
                v4 = p4;
                v6 = p6;
            } else {
                Integer p4 = parsePrefix(rem.substring(1), 32);
                if (p4 == null) return null;
                v4 = p4;
            }
        }
        return new HostAndDualCidr(host, v4, v6);
    }

    private static Integer parsePrefix(String s, int max) {
        if (s == null || s.isEmpty() || (s.length() > 1 && s.startsWith("0"))) return null;
        try {
            int val = Integer.parseInt(s);
            return (val >= 0 && val <= max) ? val : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Returns {@code null} on malformed CIDR syntax (triggering RFC 7208 PERMERROR),
     * {@code false} if syntax is valid and client IP is absent or does not match, or {@code true} on match.
     */
    private static Boolean matchIpMechanism(InetAddress clientIp, String spec, boolean ipv4Mechanism) {
        if (spec == null || spec.isBlank()) return null;
        int slash = spec.indexOf('/');
        String ipPart = slash >= 0 ? spec.substring(0, slash) : spec;
        int maxBits = ipv4Mechanism ? 32 : 128;
        int prefix = maxBits;
        if (slash >= 0) {
            Integer parsed = parsePrefix(spec.substring(slash + 1), maxBits);
            if (parsed == null) return null;
            prefix = parsed;
        }
        if (ipv4Mechanism) {
            if (!ipPart.matches("^(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$")) {
                return null;
            }
        } else {
            if (!ipPart.contains(":") || !IpAddressUtils.isValidIpv6(ipPart)) {
                return null;
            }
        }
        try {
            InetAddress netAddr = InetAddress.getByName(ipPart);
            byte[] netBytes = toCanonicalBytes(netAddr, ipv4Mechanism);
            if (netBytes == null) return null;
            if (clientIp == null) return false;
            byte[] clientBytes = toCanonicalBytes(clientIp, ipv4Mechanism);
            if (clientBytes == null) return false;
            return prefixMatches(clientBytes, netBytes, prefix);
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean cidrMatches(InetAddress clientIp, String recordIp, int prefix, boolean ipv4) {
        if (clientIp == null || recordIp == null || !IpAddressUtils.isIpLiteral(recordIp.trim())) return false;
        try {
            byte[] c = toCanonicalBytes(clientIp, ipv4);
            byte[] n = toCanonicalBytes(InetAddress.getByName(recordIp.trim()), ipv4);
            return c != null && n != null && prefixMatches(c, n, prefix);
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] toCanonicalBytes(InetAddress addr, boolean wantIpv4) {
        byte[] raw = addr.getAddress();
        if (wantIpv4) {
            return raw.length == 4 ? raw : null;
        }
        if (raw.length == 16) return raw;
        // If Java unwrapped ::ffff:a.b.c.d into 4-byte Inet4Address for an ip6 mechanism, restore 16-byte ::ffff:0:0/96 form
        if (raw.length == 4) {
            byte[] mapped = new byte[16];
            mapped[10] = (byte) 0xFF;
            mapped[11] = (byte) 0xFF;
            System.arraycopy(raw, 0, mapped, 12, 4);
            return mapped;
        }
        return null;
    }

    private static boolean prefixMatches(byte[] a, byte[] b, int prefixBits) {
        int fullBytes = prefixBits / 8;
        int remBits = prefixBits % 8;
        for (int i = 0; i < fullBytes; i++) {
            if (a[i] != b[i]) return false;
        }
        if (remBits > 0) {
            int mask = (0xFF << (8 - remBits)) & 0xFF;
            return ((a[fullBytes] & 0xFF) & mask) == ((b[fullBytes] & 0xFF) & mask);
        }
        return true;
    }

    private static String extractMxHostname(String rawMx) {
        if (rawMx == null || rawMx.isBlank()) return null;
        String[] parts = rawMx.trim().split("\\s+");
        String candidate = parts[parts.length - 1];
        if (candidate.endsWith(".")) candidate = candidate.substring(0, candidate.length() - 1);
        if (candidate.isEmpty()) return null; // RFC 7505 null MX ("0 .")
        return normalizeAsciiDomain(candidate);
    }

    // =========================================================================
    // RFC 7489 DMARC POLICY DISCOVERY (SEPARATE FROM MESSAGE EVALUATION)
    // =========================================================================

    public DnsDmarcRecord lookupDmarc(String domain) {
        String cleanDomain = normalizeAsciiDomain(domain);
        if (cleanDomain == null) {
            return new DnsDmarcRecord("_dmarc." + domain, false, null, "none", null, null, null,
                    "LOOKUP_FAILED", "Rejected unsafe DNS query name.", "r", "r", false);
        }

        String primaryHost = "_dmarc." + cleanDomain;
        String rootDomain = DomainUtils.extractRegistrableDomain(cleanDomain);
        List<String> hostsToTry = new ArrayList<>();
        hostsToTry.add(primaryHost);
        if (rootDomain != null && !rootDomain.equalsIgnoreCase(cleanDomain)) {
            hostsToTry.add("_dmarc." + rootDomain);
        }

        String lastLookupError = null;
        for (int idx = 0; idx < hostsToTry.size(); idx++) {
            String host = hostsToTry.get(idx);
            boolean orgFallback = (idx > 0);
            try {
                List<String> txts = queryDnsRecords(host, "TXT");
                List<String> dmarcCandidates = new ArrayList<>();
                for (String txt : txts) {
                    if (txt != null && DMARC_VERSION_PREFIX.matcher(txt).matches()) {
                        dmarcCandidates.add(txt.trim());
                    }
                }
                if (dmarcCandidates.isEmpty()) {
                    continue;
                }
                if (dmarcCandidates.size() > 1) {
                    // RFC 7489 §6.6.3: multiple DMARC records at the same DNS node invalidate policy discovery at that node
                    return new DnsDmarcRecord(
                            host, false, String.join(" | ", dmarcCandidates), "none", null, null, null,
                            "INVALID_POLICY",
                            "Multiple (" + dmarcCandidates.size() + ") v=DMARC1 TXT records at " + host + " (invalid per RFC 7489 §6.6.3)",
                            "r", "r", orgFallback
                    );
                }

                String txt = dmarcCandidates.get(0);
                Map<String, String> tags = parseOrderedTags(txt);
                List<String> tagKeys = new ArrayList<>(tags.keySet());
                if (tagKeys.isEmpty() || !"v".equals(tagKeys.get(0)) || !"DMARC1".equalsIgnoreCase(tags.get("v"))) {
                    return new DnsDmarcRecord(host, false, txt, "none", null, null, null,
                            "INVALID_POLICY", "Malformed DMARC record: v=DMARC1 must be the first tag", "r", "r", orgFallback);
                }

                String rawP = tags.get("p");
                if (rawP == null || rawP.isBlank()) {
                    return new DnsDmarcRecord(host, false, txt, "none", null, null, null,
                            "INVALID_POLICY", "Malformed DMARC record: required p= policy tag is missing", "r", "r", orgFallback);
                }
                String normP = rawP.trim().toLowerCase(Locale.ROOT);
                if (!Set.of("none", "quarantine", "reject").contains(normP)) {
                    return new DnsDmarcRecord(host, false, txt, "none", null, null, null,
                            "INVALID_POLICY", "Malformed DMARC record: invalid p=" + rawP, "r", "r", orgFallback);
                }

                String rawSp = tags.get("sp");
                String normSp = null;
                if (rawSp != null && !rawSp.isBlank()) {
                    String candSp = rawSp.trim().toLowerCase(Locale.ROOT);
                    if (Set.of("none", "quarantine", "reject").contains(candSp)) {
                        normSp = candSp;
                    }
                }

                String adkim = normalizeAlignmentMode(tags.get("adkim"));
                String aspf = normalizeAlignmentMode(tags.get("aspf"));
                String pct = tags.get("pct");
                String rua = tags.get("rua");

                String effective = (orgFallback && normSp != null) ? normSp : normP;
                String discoveryStatus = switch (effective) {
                    case "reject" -> "POLICY_REJECT";
                    case "quarantine" -> "POLICY_QUARANTINE";
                    default -> "POLICY_NONE";
                };

                return new DnsDmarcRecord(
                        host, true, txt, normP, normSp, pct, rua,
                        discoveryStatus, null, adkim, aspf, orgFallback
                );
            } catch (Exception e) {
                lastLookupError = shortError(e);
            }
        }

        if (lastLookupError != null) {
            return new DnsDmarcRecord(
                    primaryHost, false, null, "none", null, null, null, "LOOKUP_FAILED",
                    "DNS lookup failed: " + lastLookupError, "r", "r", false
            );
        }
        return new DnsDmarcRecord(
                primaryHost, false, null, "none", null, null, null, "NOT_PUBLISHED",
                "No v=DMARC1 TXT record published", "r", "r", false
        );
    }

    private static String normalizeAlignmentMode(String raw) {
        if (raw == null) return "r";
        String c = raw.trim().toLowerCase(Locale.ROOT);
        return "s".equals(c) ? "s" : "r";
    }

    // =========================================================================
    // RFC 6376 / RFC 8617 DKIM & ARC PUBLIC KEY RETRIEVAL
    // =========================================================================

    public List<DnsDkimKeyRecord> lookupDkimKeys(List<String> signatureHeaders) {
        if (signatureHeaders == null || signatureHeaders.isEmpty()) return List.of();
        List<DnsDkimKeyRecord> results = new ArrayList<>();
        Set<String> seenPairs = new LinkedHashSet<>();

        for (String header : signatureHeaders) {
            if (header == null || header.isBlank()) continue;
            Map<String, String> tags = parseOrderedTags(header);
            String selector = stripAllWhitespace(tags.get("s"));
            String domain = stripAllWhitespace(tags.get("d"));
            if (selector == null || selector.isEmpty() || domain == null || domain.isEmpty()) {
                continue;
            }
            String pairKey = selector.toLowerCase(Locale.ROOT) + "|" + domain.toLowerCase(Locale.ROOT);
            if (!seenPairs.add(pairKey)) {
                continue;
            }

            String queryHost = selector + "._domainkey." + domain;
            try {
                List<String> txts = queryDnsRecords(queryHost, "TXT");
                String matched = txts.stream()
                        .filter(t -> t != null && (t.toLowerCase(Locale.ROOT).contains("p=") || t.toLowerCase(Locale.ROOT).contains("v=dkim1")))
                        .findFirst()
                        .orElse(txts.isEmpty() ? null : txts.get(0));
                if (matched != null) {
                    Map<String, String> keyTags = parseOrderedTags(matched);
                    String keyType = keyTags.get("k");
                    keyType = (keyType == null || keyType.isBlank()) ? "rsa" : keyType.trim().toLowerCase(Locale.ROOT);
                    String pubKey = keyTags.get("p");
                    String cleanPub = pubKey != null ? stripAllWhitespace(pubKey) : null;

                    if (pubKey == null) {
                        results.add(new DnsDkimKeyRecord(
                                selector, domain, queryHost, true, matched, keyType, false,
                                "INVALID_PUBLIC_KEY", "DKIM DNS TXT record is missing required p= tag", false));
                    } else if (cleanPub.isEmpty()) {
                        results.add(new DnsDkimKeyRecord(
                                selector, domain, queryHost, true, matched, keyType, false,
                                "KEY_REVOKED", "DKIM public key revoked (empty p= tag in DNS)", false));
                    } else {
                        results.add(new DnsDkimKeyRecord(
                                selector, domain, queryHost, true, matched, keyType, true,
                                "KEY_PRESENT", null, false));
                    }
                } else {
                    results.add(new DnsDkimKeyRecord(
                            selector, domain, queryHost, false, null, null, false,
                            "KEY_NOT_FOUND", "No DKIM TXT public key found in DNS", false));
                }
            } catch (Exception e) {
                results.add(new DnsDkimKeyRecord(
                        selector, domain, queryHost, false, null, null, false,
                        "LOOKUP_FAILED", "DNS lookup failed: " + shortError(e), true));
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
            } catch (Exception e) {
                log.debug("BIMI DNS lookup failed for {}: {}", h, e.toString());
            }
        }
        return null;
    }

    public static boolean isValidDnsQueryName(String host) {
        if (host == null || host.isBlank() || host.length() > 253) return false;
        String clean = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        return SAFE_DNS_QNAME.matcher(clean).matches();
    }

    public List<String> queryDnsRecords(String host, String type) throws Exception {
        if (!isValidDnsQueryName(host)) {
            throw new IllegalArgumentException("Rejected unsafe DNS query name.");
        }
        String cleanHost = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        String key = type.toUpperCase(Locale.ROOT) + ":" + cleanHost.toLowerCase(Locale.ROOT);
        CachedDnsRecords cached = recordCache.get(key);
        long nowMs = System.currentTimeMillis();
        if (cached != null) {
            if (nowMs < cached.expiresAtMillis()) {
                return cached.records();
            }
            recordCache.remove(key, cached);
        }

        List<String> resolved = resolver.query(cleanHost, type.toUpperCase(Locale.ROOT));
        List<String> immutable = resolved != null ? List.copyOf(resolved) : List.of();
        if (recordCache.size() >= MAX_CACHE_ENTRIES) recordCache.clear();
        recordCache.put(key, new CachedDnsRecords(immutable, nowMs + CACHE_TTL_MS));
        return immutable;
    }

    public boolean isDnsRecordCached(String host, String type) {
        if (host == null || type == null) return false;
        String cleanHost = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        String key = type.toUpperCase(Locale.ROOT) + ":" + cleanHost.toLowerCase(Locale.ROOT);
        CachedDnsRecords cached = recordCache.get(key);
        return cached != null && System.currentTimeMillis() < cached.expiresAtMillis();
    }

    private static boolean isTimeoutException(Throwable e) {
        Throwable cur = e;
        while (cur != null) {
            if (cur instanceof java.net.SocketTimeoutException) return true;
            String msg = cur.getMessage();
            if (msg != null && msg.toLowerCase(Locale.ROOT).contains("timed out")) return true;
            cur = cur.getCause();
        }
        return false;
    }

    private List<String> queryJndiDnsRecords(String cleanHost, String type) throws Exception {
        List<String> records = new ArrayList<>();
        DirContext ctx = null;
        try {
            Hashtable<String, String> env = new Hashtable<>();
            env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory");
            env.put("com.sun.jndi.dns.timeout.initial", "2000");
            env.put("com.sun.jndi.dns.timeout.retries", "1");
            ctx = new InitialDirContext(env);
            Attributes attrs = ctx.getAttributes(cleanHost, new String[]{type});
            Attribute attr = attrs.get(type);
            if (attr != null) {
                NamingEnumeration<?> all = attr.getAll();
                while (all.hasMore()) {
                    String raw = String.valueOf(all.next());
                    records.add("TXT".equalsIgnoreCase(type) ? cleanTxtRecord(raw) : raw.trim());
                }
            }
            return records;
        } catch (NameNotFoundException e) {
            return List.of();
        } finally {
            if (ctx != null) {
                try {
                    ctx.close();
                } catch (Exception e) {
                    log.debug("Failed to close JNDI DNS context: {}", e.toString());
                }
            }
        }
    }

    private String cleanTxtRecord(String raw) {
        String trimmed = raw.trim();
        // RFC 7208 §3.3 / RFC 6376 §3.6.2: multi-string TXT RDATA chunks are concatenated directly without spaces
        trimmed = trimmed.replaceAll("\"\\s+\"", "");
        return trimmed.replaceAll("^\"|\"$", "").trim();
    }

    private static String normalizeAsciiDomain(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String clean = raw.trim();
        if (clean.endsWith(".")) clean = clean.substring(0, clean.length() - 1);
        if (clean.isEmpty()) return null;
        try {
            String ascii = IDN.toASCII(clean, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
            return isValidDnsQueryName(ascii) ? ascii : null;
        } catch (Exception e) {
            return null;
        }
    }

    private String extractSpfAll(String spfRecord) {
        Matcher m = SPF_ALL_PATTERN.matcher(spfRecord);
        if (!m.find()) return null;
        String tok = m.group(1).toLowerCase(Locale.ROOT);
        return tok.equals("all") ? "+all" : tok;
    }

    private static Map<String, String> parseOrderedTags(String record) {
        Map<String, String> map = new LinkedHashMap<>();
        if (record == null) return map;
        Matcher m = TAG_PATTERN.matcher(record);
        while (m.find()) {
            map.putIfAbsent(m.group(1).trim().toLowerCase(Locale.ROOT), m.group(2).trim());
        }
        return map;
    }

    private static String stripAllWhitespace(String s) {
        return s == null ? null : s.replaceAll("\\s+", "");
    }

    private String shortError(Exception e) {
        String msg = e.getMessage();
        if (msg == null || msg.isBlank()) return e.getClass().getSimpleName();
        return msg.length() > 90 ? msg.substring(0, 90) + "..." : msg;
    }
}
