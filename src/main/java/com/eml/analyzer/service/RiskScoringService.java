package com.eml.analyzer.service;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuthProtocolStatus;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DmarcEvaluationResult;
import com.eml.analyzer.model.DomainMismatchWarning;
import com.eml.analyzer.model.EvidenceCorrelation;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.model.HeaderEntry;
import com.eml.analyzer.model.HtmlObfuscationFinding;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.model.MitreTechnique;
import com.eml.analyzer.model.QrCodeFinding;
import com.eml.analyzer.model.RdapDomainInfo;
import com.eml.analyzer.model.ReceivedHop;
import com.eml.analyzer.model.RiskAssessment;
import com.eml.analyzer.model.RiskAssessment.ScoreContribution;
import com.eml.analyzer.model.TrackingPixel;
import com.eml.analyzer.util.DomainUtils;
import com.eml.analyzer.util.EmailHeaderUtils;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Explainable, deterministic Risk Scoring Engine.
 * Produces deduplicated standardized Findings, invokes EvidenceCorrelationService,
 * applies correlation-aware & diminishing-returns weighting across 6 categories
 * (Identity, Authentication, Infrastructure, Content, Links, Attachments),
 * and separates Risk Score, Confidence, and Automated Verdict.
 */
@Service
public class RiskScoringService {

    private static final List<String> SUSPICIOUS_MAILERS = List.of(
            "phpmailer", "php/", "bulkmail", "sendblaster", "swiftmailer",
            "massmailer", "python", "curl", "leaf", "kingmailer", "anonymailer"
    );

    private final EvidenceCorrelationService correlationService;

    public RiskScoringService(EvidenceCorrelationService correlationService) {
        this.correlationService = correlationService;
    }

    public record ScoringOutput(
            List<Finding> findings,
            List<EvidenceCorrelation> correlations,
            RiskAssessment riskAssessment,
            List<MitreTechnique> mitreTechniques
    ) {}

    public ScoringOutput evaluate(
            List<HeaderEntry> headers,
            AddressInfo from,
            AddressInfo returnPath,
            AddressInfo replyTo,
            List<DomainMismatchWarning> domainWarnings,
            AuthResults auth,
            List<DkimVerificationResult> dkimVerifications,
            ArcValidationResult arcValidation,
            LiveDnsReport liveDns,
            List<RdapDomainInfo> rdapChecks,
            List<ReceivedHop> hops,
            List<ExtractedLink> links,
            List<TrackingPixel> trackingPixels,
            List<QrCodeFinding> qrFindings,
            List<AttachmentInfo> attachments,
            boolean multipartMismatch,
            Double multipartSimilarity,
            List<HtmlObfuscationFinding> htmlFindings,
            boolean fakeReplyThread,
            boolean airGapped,
            String analyzedAt
    ) {
        Map<String, Finding> deduplicatedFindings = new LinkedHashMap<>();

        HeaderEntry fromHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "From");
        HeaderEntry rpHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "Return-Path");
        HeaderEntry rtHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "Reply-To");
        HeaderEntry msgIdHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "Message-ID");
        HeaderEntry authHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "Authentication-Results");
        HeaderEntry subjHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "Subject");
        HeaderEntry xMailerHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "X-Mailer");
        HeaderEntry userAgentHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "User-Agent");
        HeaderEntry phpScriptHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "X-PHP-Originating-Script");

        // --- 1. IDENTITY ---
        int domIdx = 1;
        for (DomainMismatchWarning w : domainWarnings) {
            boolean isHigh = "HIGH".equalsIgnoreCase(w.severity());
            int weight;
            List<Integer> lines = new ArrayList<>();
            if (w.comparedFields().contains("From") && w.comparedFields().contains("Return-Path")) {
                weight = isHigh ? 18 : 4;
                lines.addAll(EmailHeaderUtils.lineRange(fromHdr));
                lines.addAll(EmailHeaderUtils.lineRange(rpHdr));
            } else if (w.comparedFields().contains("From") && w.comparedFields().contains("Reply-To")) {
                weight = isHigh ? 22 : 5;
                lines.addAll(EmailHeaderUtils.lineRange(fromHdr));
                lines.addAll(EmailHeaderUtils.lineRange(rtHdr));
            } else {
                weight = isHigh ? 8 : 2;
                lines.addAll(EmailHeaderUtils.lineRange(rpHdr));
                lines.addAll(EmailHeaderUtils.lineRange(rtHdr));
            }
            String id = String.format("IDN-DOM-%02d", domIdx++);
            deduplicatedFindings.put(id, new Finding(
                    id, "IDENTITY", isHigh ? "HIGH" : "LOW",
                    w.comparedFields() + (isHigh ? " Domain Mismatch" : " Subdomain Variance"),
                    w.message(),
                    Map.of("comparison", w.comparedFields(), "firstDomain", w.firstDomain(), "secondDomain", w.secondDomain()),
                    "HIGH", "RFC 5322 Headers", analyzedAt,
                    "Verify whether the sending service is legitimately authorized to send on behalf of the From domain.",
                    List.of(w.firstDomain(), w.secondDomain()),
                    isHigh ? List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Spoofed sender domain alignment.")) : List.of(),
                    weight, dedupeLines(lines)
            ));
        }

        // Punycode / IDN homograph check on sender domains
        checkPunycodeSender(deduplicatedFindings, "From", from, fromHdr, analyzedAt);
        checkPunycodeSender(deduplicatedFindings, "Reply-To", replyTo, rtHdr, analyzedAt);
        checkPunycodeSender(deduplicatedFindings, "Return-Path", returnPath, rpHdr, analyzedAt);

        // RDAP Newly Registered Domain (<30d)
        for (RdapDomainInfo rdap : rdapChecks) {
            if (rdap.newlyRegistered()) {
                String id = "IDN-RDAP-" + rdap.sourceField().toUpperCase(Locale.ROOT);
                List<Integer> lines = "From".equalsIgnoreCase(rdap.sourceField())
                        ? EmailHeaderUtils.lineRange(fromHdr) : EmailHeaderUtils.lineRange(rtHdr);
                deduplicatedFindings.putIfAbsent(id, new Finding(
                        id, "IDENTITY", "CRITICAL",
                        "Newly Registered Domain (" + rdap.domain() + " — " + rdap.ageDays() + " days old)",
                        "Domain registered less than 30 days ago according to live RDAP registry lookup.",
                        Map.of("domain", rdap.domain(), "registrationDate", String.valueOf(rdap.registrationDate()),
                                "ageDays", String.valueOf(rdap.ageDays()), "lookupTime", String.valueOf(rdap.lookupTimestamp())),
                        "HIGH", "Live RDAP Registry", rdap.lookupTimestamp(),
                        "Treat newly registered domains impersonating established brands as high-risk staging infrastructure.",
                        List.of(rdap.domain()),
                        List.of(mitre("T1583.001", "Acquire Infrastructure: Domains", "Resource Development", "Newly registered domain (<30 days).")),
                        28, lines
                ));
            }
        }

        if (fakeReplyThread) {
            deduplicatedFindings.put("IDN-THREAD-01", new Finding(
                    "IDN-THREAD-01", "IDENTITY", "HIGH",
                    "Fake Reply / Forward Thread Hijacking",
                    "Subject begins with Re:/Fwd: prefix, but both In-Reply-To and References headers are completely absent.",
                    Map.of("subject", subjHdr != null ? subjHdr.value() : "", "inReplyTo", "<missing>", "references", "<missing>"),
                    "MEDIUM", "RFC 5322 Headers", analyzedAt,
                    "Verify whether an actual prior conversation exists in mailbox logs.",
                    List.of(),
                    List.of(mitre("T1598", "Phishing for Information", "Reconnaissance", "Fake reply thread used to build false familiarity.")),
                    14, EmailHeaderUtils.lineRange(subjHdr)
            ));
        }

        if (msgIdHdr == null || msgIdHdr.value().isBlank()) {
            deduplicatedFindings.put("IDN-MSGID-01", new Finding(
                    "IDN-MSGID-01", "IDENTITY", "LOW",
                    "Missing Message-ID Header",
                    "Standard RFC 5322 Message-ID header is absent.",
                    Map.of("header", "Message-ID", "observed", "<missing>"),
                    "MEDIUM", "RFC 5322 Headers", analyzedAt,
                    "Check sending MTA configuration; custom phishing scripts frequently omit Message-ID.",
                    List.of(), List.of(), 5, List.of()
            ));
        } else if (from.present() && from.registrableDomain() != null) {
            String msgDomain = DomainUtils.extractDomainFromMessageId(msgIdHdr.value());
            String msgRoot = DomainUtils.extractRegistrableDomain(msgDomain);
            if (msgRoot != null && !msgRoot.equalsIgnoreCase(from.registrableDomain())) {
                List<Integer> lines = new ArrayList<>();
                lines.addAll(EmailHeaderUtils.lineRange(fromHdr));
                lines.addAll(EmailHeaderUtils.lineRange(msgIdHdr));
                deduplicatedFindings.put("IDN-MSGID-02", new Finding(
                        "IDN-MSGID-02", "IDENTITY", "LOW",
                        "Message-ID vs From Domain Discrepancy",
                        "The domain inside Message-ID differs from the registrable domain in the From header.",
                        Map.of("fromDomain", from.domain(), "messageIdDomain", msgDomain),
                        "MEDIUM", "RFC 5322 Headers", analyzedAt,
                        "Review whether a third-party ESP generated the Message-ID legitimately.",
                        List.of(from.domain(), msgDomain), List.of(), 7, dedupeLines(lines)
                ));
            }
        }

        // --- 2. AUTHENTICATION ---
        List<Integer> authLines = EmailHeaderUtils.lineRange(authHdr);
        addAuthFinding(deduplicatedFindings, "AUTH-SPF", auth.spf(), 18, 6, authLines, analyzedAt);
        addAuthFinding(deduplicatedFindings, "AUTH-DKIM", auth.dkim(), 14, 6, authLines, analyzedAt);
        addAuthFinding(deduplicatedFindings, "AUTH-DMARC", auth.dmarc(), 20, 7, authLines, analyzedAt);

        if (auth.rawAuthenticationHeaders().isEmpty()) {
            deduplicatedFindings.put("AUTH-HDR-MISSING", new Finding(
                    "AUTH-HDR-MISSING", "AUTHENTICATION", "MEDIUM",
                    "Missing Authentication-Results Header",
                    "No Authentication-Results header reported by receiving mail infrastructure.",
                    Map.of("header", "Authentication-Results", "observed", "<missing>"),
                    "MEDIUM", "RFC 8601 Headers", analyzedAt,
                    "Without receiving MTA authentication telemetry, SPF evaluation cannot be independently confirmed from static .eml files alone.",
                    List.of(), List.of(), 8, List.of()
            ));
        }

        // Independent cryptographic DKIM verification findings
        HeaderEntry dkimHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "DKIM-Signature");
        for (DkimVerificationResult dkim : dkimVerifications) {
            String dst = dkim.status();
            if ("BODY_HASH_MISMATCH".equals(dst)
                    || "SIGNATURE_FAILED".equals(dst)
                    || "SIGNATURE_INVALID".equals(dst)
                    || "MALFORMED_SIGNATURE".equals(dst)
                    || "KEY_REVOKED".equals(dst)
                    || "INVALID_PUBLIC_KEY".equals(dst)) {
                deduplicatedFindings.putIfAbsent("AUTH-DKIM-CRYPTO", new Finding(
                        "AUTH-DKIM-CRYPTO", "AUTHENTICATION", "HIGH",
                        "Independent Cryptographic DKIM Failure (" + dst + ")",
                        dkim.detail(),
                        Map.of("selector", dkim.selector(), "domain", dkim.domain(), "algorithm", dkim.algorithm(),
                                "bodyHashVerified", String.valueOf(dkim.bodyHashVerified()), "signatureVerified", String.valueOf(dkim.signatureVerified())),
                        "HIGH", "Local Cryptographic Verifier (RFC 6376)", analyzedAt,
                        "Message headers or body were modified after signing, key is revoked/invalid, or the DKIM-Signature is forged.",
                        dkim.domain().isEmpty() ? List.of() : List.of(dkim.domain()),
                        List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Failed cryptographic DKIM verification.")),
                        16, EmailHeaderUtils.lineRange(dkimHdr)
                ));
            } else if ("KEY_NOT_FOUND".equals(dst)) {
                deduplicatedFindings.putIfAbsent("AUTH-DKIM-NOKEY", new Finding(
                        "AUTH-DKIM-NOKEY", "AUTHENTICATION", "MEDIUM",
                        "DKIM Public Key Missing in DNS (" + dkim.selector() + "._domainkey." + dkim.domain() + ")",
                        dkim.detail(),
                        Map.of("selector", dkim.selector(), "domain", dkim.domain()),
                        "MEDIUM", "Local Cryptographic Verifier (RFC 6376)", analyzedAt,
                        "Verify whether the DKIM selector is forged or if the legitimate sender rotated out an old selector key.",
                        dkim.domain().isEmpty() ? List.of() : List.of(dkim.domain()),
                        List.of(), 10, EmailHeaderUtils.lineRange(dkimHdr)
                ));
            }
            if (dkim.unsignedTrailingBytes() > 0) {
                deduplicatedFindings.putIfAbsent("AUTH-DKIM-LENGTH", new Finding(
                        "AUTH-DKIM-LENGTH", "AUTHENTICATION", "MEDIUM",
                        "DKIM Body-Length Tag Leaves Trailing Bytes Unsigned (l=" + dkim.declaredBodyLength() + ")",
                        "DKIM-Signature uses l=" + dkim.declaredBodyLength() + " and leaves " + dkim.unsignedTrailingBytes()
                                + " trailing body octets unauthenticated (RFC 6376 §8.2 content-appending exposure).",
                        Map.of("signedOctets", String.valueOf(dkim.declaredBodyLength()),
                                "unsignedTrailingOctets", String.valueOf(dkim.unsignedTrailingBytes())),
                        "HIGH", "Local Cryptographic Verifier (RFC 6376)", analyzedAt,
                        "Inspect trailing body content carefully for appended malicious links or HTML smuggling.",
                        List.of(), List.of(mitre("T1027", "Obfuscated Files or Information", "Defense Evasion", "DKIM l= unsigned content tail.")),
                        10, EmailHeaderUtils.lineRange(dkimHdr)
                ));
            }
        }

        // Independent RFC 7208 SPF & RFC 7489 DMARC alignment findings (when not already penalized via MTA headers)
        if (liveDns != null && liveDns.spf() != null) {
            String spfEval = liveDns.spf().evaluationResult();
            if (("FAIL".equals(spfEval) || "PERMERROR".equals(spfEval)) && !deduplicatedFindings.containsKey("AUTH-SPF")) {
                deduplicatedFindings.put("AUTH-SPF-EVAL", new Finding(
                        "AUTH-SPF-EVAL", "AUTHENTICATION", "HIGH",
                        "Independent RFC 7208 SPF Evaluation Failure (" + spfEval + ")",
                        liveDns.spf().evaluationNote() != null ? liveDns.spf().evaluationNote() : "SPF evaluation returned " + spfEval,
                        Map.of("domain", String.valueOf(liveDns.spf().evaluatedDomain()),
                                "clientIp", String.valueOf(liveDns.spf().evaluatedClientIp()),
                                "dnsLookups", liveDns.spf().dnsLookupCount() + "/10"),
                        "HIGH", "Independent SPF Evaluator (RFC 7208)", analyzedAt,
                        "Originating relay IP is unauthorized by the domain's published SPF record, or the SPF policy is invalid.",
                        liveDns.spf().evaluatedDomain() != null ? List.of(liveDns.spf().evaluatedDomain()) : List.of(),
                        List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Failed RFC 7208 SPF evaluation.")),
                        16, EmailHeaderUtils.lineRange(rpHdr != null ? rpHdr : fromHdr)
                ));
            }
        }

        DmarcEvaluationResult dmarcEval = auth.dmarcEvaluation();
        if (dmarcEval != null) {
            if (("FAIL".equals(dmarcEval.evaluationResult()) || "PERMERROR".equals(dmarcEval.evaluationResult()))
                    && !"FAIL".equalsIgnoreCase(auth.dmarc().level())) {
                deduplicatedFindings.put("AUTH-DMARC-EVAL", new Finding(
                        "AUTH-DMARC-EVAL", "AUTHENTICATION", "HIGH",
                        "Independent RFC 7489 DMARC Evaluation Failure (" + dmarcEval.evaluationResult() + ")",
                        dmarcEval.explanation(),
                        Map.of("fromDomain", String.valueOf(dmarcEval.fromDomain()),
                                "effectivePolicy", String.valueOf(dmarcEval.effectivePolicy()),
                                "spfAligned", String.valueOf(dmarcEval.spfAligned()),
                                "dkimAligned", String.valueOf(dmarcEval.dkimAligned())),
                        "HIGH", "Independent DMARC Evaluator (RFC 7489)", analyzedAt,
                        "Message failed DMARC identifier alignment against the published domain policy.",
                        dmarcEval.fromDomain() != null ? List.of(dmarcEval.fromDomain()) : List.of(),
                        List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Failed RFC 7489 DMARC alignment.")),
                        18, EmailHeaderUtils.lineRange(fromHdr)
                ));
            } else if (!dmarcEval.spfDmarcPass() && !dmarcEval.dkimDmarcPass()
                    && (dmarcEval.spfAuthenticated() || dmarcEval.dkimAuthenticated())
                    && !"FAIL".equalsIgnoreCase(auth.dmarc().level())) {
                deduplicatedFindings.putIfAbsent("AUTH-ALIGN-MISMATCH", new Finding(
                        "AUTH-ALIGN-MISMATCH", "AUTHENTICATION", "MEDIUM",
                        "SPF/DKIM Passed on Unaligned Third-Party Domain",
                        dmarcEval.explanation(),
                        Map.of("fromDomain", String.valueOf(dmarcEval.fromDomain()),
                                "spfDomain", String.valueOf(dmarcEval.spfIdentityDomain()),
                                "dkimDomains", dmarcEval.authenticatedDkimDomains().toString()),
                        "HIGH", "Independent DMARC Evaluator (RFC 7489)", analyzedAt,
                        "Passing SPF or DKIM on an attacker-controlled or unaligned ESP domain does not authenticate the claimed From domain.",
                        dmarcEval.fromDomain() != null ? List.of(dmarcEval.fromDomain()) : List.of(),
                        List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Unaligned authentication pass.")),
                        12, EmailHeaderUtils.lineRange(fromHdr)
                ));
            }
        }

        if (arcValidation != null && arcValidation.present()) {
            String arcSt = arcValidation.chainValidationStatus();
            if ("FAIL".equals(arcSt) || "INVALID_CHAIN".equals(arcSt) || "INCOMPLETE_CHAIN".equals(arcSt) || "CRYPTO_FAIL".equals(arcSt)) {
                deduplicatedFindings.put("AUTH-ARC-FAIL", new Finding(
                        "AUTH-ARC-FAIL", "AUTHENTICATION", "CRYPTO_FAIL".equals(arcSt) ? "HIGH" : "MEDIUM",
                        "ARC Chain Validation Failure (" + arcSt + ")",
                        arcValidation.note(),
                        Map.of("arcInstances", String.valueOf(arcValidation.instanceCount()),
                                "verificationLevel", String.valueOf(arcValidation.verificationLevel()),
                                "seals", String.join("; ", arcValidation.sealStatuses())),
                        "CRYPTO_FAIL".equals(arcSt) ? "HIGH" : "MEDIUM",
                        "RFC 8617 ARC Validator", analyzedAt,
                        "Inspect intermediate forwarding hops for message tampering or malformed ARC seals.",
                        List.of(), List.of(), "CRYPTO_FAIL".equals(arcSt) ? 14 : 10, List.of()
                ));
            }
        }

        if (liveDns != null && !liveDns.airGapped() && liveDns.dmarc() != null && liveDns.dmarc().found()
                && "none".equalsIgnoreCase(liveDns.dmarc().policy())) {
            deduplicatedFindings.put("AUTH-DNS-DMARC-NONE", new Finding(
                    "AUTH-DNS-DMARC-NONE", "AUTHENTICATION", "LOW",
                    "Permissive Live DMARC Policy (p=none)",
                    "Sender domain publishes a monitoring-only DMARC policy (p=none) that does not instruct receivers to quarantine or reject spoofed mail.",
                    Map.of("queryHost", String.valueOf(liveDns.dmarc().queryDomain()), "policy", "p=none"),
                    "HIGH", "Live DNS TXT", analyzedAt,
                    "Treat authentication alignment on p=none domains with caution.",
                    liveDns.targetDomain() != null ? List.of(liveDns.targetDomain()) : List.of(),
                    List.of(), 4, EmailHeaderUtils.lineRange(fromHdr)
            ));
        }

        HeaderEntry mailerCandidate = xMailerHdr != null ? xMailerHdr : userAgentHdr;
        if (mailerCandidate != null) {
            String lowerVal = mailerCandidate.value().toLowerCase(Locale.ROOT);
            if (SUSPICIOUS_MAILERS.stream().anyMatch(lowerVal::contains)) {
                deduplicatedFindings.put("AUTH-MAILER-01", new Finding(
                        "AUTH-MAILER-01", "AUTHENTICATION", "HIGH",
                        "Scripted / Bulk Mailer Fingerprint Detected",
                        "X-Mailer or User-Agent header matches a scripted or mass-mailing tool frequently observed in phishing campaigns.",
                        Map.of("header", mailerCandidate.name(), "value", mailerCandidate.value()),
                        "MEDIUM", "RFC 5322 Headers", analyzedAt,
                        "Confirm whether legitimate business systems use this mailing library for the claimed sender domain.",
                        List.of(mailerCandidate.value()), List.of(), 12, EmailHeaderUtils.lineRange(mailerCandidate)
                ));
            }
        }
        if (phpScriptHdr != null) {
            deduplicatedFindings.put("AUTH-PHP-01", new Finding(
                    "AUTH-PHP-01", "AUTHENTICATION", "HIGH",
                    "X-PHP-Originating-Script Header Present",
                    "Email was originated directly by a server-side PHP script, commonly indicative of a compromised web host.",
                    Map.of("header", phpScriptHdr.name(), "value", phpScriptHdr.value()),
                    "HIGH", "RFC 5322 Headers", analyzedAt,
                    "Investigate whether the originating web server has been compromised.",
                    List.of(), List.of(), 15, EmailHeaderUtils.lineRange(phpScriptHdr)
            ));
        }

        // --- 3. INFRASTRUCTURE ---
        Set<String> seenSpamhaus = new LinkedHashSet<>();
        Set<String> seenVtIp = new LinkedHashSet<>();
        Set<String> seenAbuse = new LinkedHashSet<>();

        for (ReceivedHop hop : hops) {
            List<Integer> hopLines = buildLineRange(hop.startLine(), hop.endLine());

            if (hop.clockSkewDetected()) {
                String id = "INF-SKEW-HOP" + hop.hopNumber();
                deduplicatedFindings.putIfAbsent(id, new Finding(
                        id, "INFRASTRUCTURE", "MEDIUM",
                        "Routing Timestamp Clock Skew at Hop #" + hop.hopNumber(),
                        "Received hop timestamp shows a negative time delta (" + hop.delaySeconds() + "s) relative to the preceding hop.",
                        Map.of("hop", "#" + hop.hopNumber(), "deltaSeconds", String.valueOf(hop.delaySeconds()), "timestamp", hop.timestamp()),
                        "MEDIUM", "Received Routing Chain", hop.timestamp(),
                        "Check for forged Received headers or unsynchronized MTA NTP clocks.",
                        hop.ipAddresses().stream().map(i -> i.ip()).toList(),
                        List.of(mitre("T1070.006", "Indicator Removal: Timestomping", "Defense Evasion", "Chronological timestamp discrepancy across hops.")),
                        10, hopLines
                ));
            }

            for (IpEnrichment ip : hop.enrichedIps()) {
                if (ip.internal()) continue;

                if (ip.spamhaus() != null && ip.spamhaus().listed() && seenSpamhaus.add(ip.ip())) {
                    deduplicatedFindings.put("INF-SPAMHAUS-" + ip.ip(), new Finding(
                            "INF-SPAMHAUS-" + ip.ip(), "INFRASTRUCTURE", "CRITICAL",
                            "Relay IP Listed on Spamhaus ZEN (" + ip.ip() + ")",
                            "Public relay IP returned a valid 127.0.0.x listing on zen.spamhaus.org.",
                            Map.of("ip", ip.ip(), "codes", String.join(", ", ip.spamhaus().returnCodes()), "asn", String.valueOf(ip.asn())),
                            "HIGH", "Live Spamhaus DNSBL", analyzedAt,
                            "Block or rate-limit traffic originating from this IP after verifying gateway logs.",
                            List.of(ip.ip()), List.of(), 28, hopLines
                    ));
                }

                if (ip.virusTotal() != null && ip.virusTotal().lookupStatus() == LookupStatus.MALICIOUS && seenVtIp.add(ip.ip())) {
                    int w = Math.min(30, 15 + ip.virusTotal().malicious() * 3);
                    deduplicatedFindings.put("INF-VT-" + ip.ip(), new Finding(
                            "INF-VT-" + ip.ip(), "INFRASTRUCTURE", "CRITICAL",
                            "VirusTotal Malicious IP (" + ip.ip() + " — " + ip.virusTotal().malicious() + "/" + ip.virusTotal().totalEngines() + ")",
                            "Multiple VirusTotal security engines flagged this relay IP as malicious.",
                            Map.of("ip", ip.ip(), "malicious", String.valueOf(ip.virusTotal().malicious()), "totalEngines", String.valueOf(ip.virusTotal().totalEngines())),
                            "HIGH", "VirusTotal API v3", analyzedAt,
                            "Review VirusTotal intelligence report and correlate with internal SIEM logs.",
                            List.of(ip.ip()), List.of(), w, hopLines
                    ));
                }

                AbuseIpDbResult ab = ip.abuseIpDb();
                if (ab != null && ab.queried() && seenAbuse.add(ip.ip())) {
                    if (ab.abuseConfidenceScore() >= 25) {
                        int w = ab.abuseConfidenceScore() >= 75 ? 25 : 16;
                        deduplicatedFindings.put("INF-ABUSE-" + ip.ip(), new Finding(
                                "INF-ABUSE-" + ip.ip(), "INFRASTRUCTURE", ab.abuseConfidenceScore() >= 75 ? "CRITICAL" : "HIGH",
                                "AbuseIPDB High Abuse Score (" + ip.ip() + " — " + ab.abuseConfidenceScore() + "%)",
                                "AbuseIPDB reports elevated malicious activity (" + ab.totalReports() + " reports in last 90 days).",
                                Map.of("ip", ip.ip(), "abuseConfidenceScore", ab.abuseConfidenceScore() + "%", "totalReports", String.valueOf(ab.totalReports()), "usageType", String.valueOf(ab.usageType())),
                                "HIGH", "AbuseIPDB API v2", analyzedAt,
                                "Investigate other inbound messages relayed through this IP.",
                                List.of(ip.ip()), List.of(), w, hopLines
                        ));
                    }
                    if (ab.isTor()) {
                        deduplicatedFindings.put("INF-TOR-" + ip.ip(), new Finding(
                                "INF-TOR-" + ip.ip(), "INFRASTRUCTURE", "HIGH",
                                "Tor Exit Node Relay (" + ip.ip() + ")",
                                "Sending IP is flagged as a Tor exit node by AbuseIPDB.",
                                Map.of("ip", ip.ip(), "isTor", "true"),
                                "HIGH", "AbuseIPDB API v2", analyzedAt,
                                "Legitimate enterprise mail rarely relays through Tor exit nodes.",
                                List.of(ip.ip()), List.of(), 15, hopLines
                        ));
                    }
                }
            }
        }

        if (hops.isEmpty()) {
            deduplicatedFindings.put("INF-HOPS-MISSING", new Finding(
                    "INF-HOPS-MISSING", "INFRASTRUCTURE", "LOW",
                    "Missing Received Routing Headers",
                    "No Received headers found to reconstruct SMTP transit infrastructure.",
                    Map.of("receivedHopCount", "0"),
                    "LOW", "RFC 5322 Headers", analyzedAt,
                    "Obtain original raw .eml directly from mail gateway rather than forwarded copy.",
                    List.of(), List.of(), 4, List.of()
            ));
        }

        // --- 4. CONTENT ---
        if (multipartMismatch) {
            String pct = multipartSimilarity != null ? String.format(Locale.US, "%.0f%%", multipartSimilarity * 100.0) : "0%";
            deduplicatedFindings.put("CNT-MIME-MISMATCH", new Finding(
                    "CNT-MIME-MISMATCH", "CONTENT", "HIGH",
                    "Multipart Plaintext vs HTML Content Divergence (" + pct + " similarity)",
                    "The text/plain and text/html MIME bodies contain drastically different text, a common filter-evasion technique.",
                    Map.of("tokenSimilarity", pct),
                    "HIGH", "MIME Inspector", analyzedAt,
                    "Compare plaintext and HTML parts directly in the MIME & HTML and Visual Preview tabs.",
                    List.of(),
                    List.of(mitre("T1027", "Obfuscated Files or Information", "Defense Evasion", "Multipart text/HTML divergence.")),
                    14, List.of()
            ));
        }

        for (HtmlObfuscationFinding hf : htmlFindings) {
            String id = "CNT-" + hf.code();
            int w = "CRITICAL".equals(hf.severity()) ? 20 : ("HIGH".equals(hf.severity()) ? 14 : 6);
            List<MitreTechnique> m = hf.code().contains("PASSWORD") || hf.code().contains("FORM")
                    ? List.of(mitre("T1598", "Phishing for Information", "Reconnaissance", "Embedded HTML credential form."))
                    : List.of(mitre("T1027", "Obfuscated Files or Information", "Defense Evasion", "HTML/CSS obfuscation technique."));
            deduplicatedFindings.putIfAbsent(id, new Finding(
                    id, "CONTENT", hf.severity(), hf.title(), hf.detail(),
                    Map.of("code", hf.code(), "snippet", hf.snippet() != null ? hf.snippet() : ""),
                    "HIGH", "HTML Body Inspector", analyzedAt,
                    "Inspect rendered HTML inside the sandboxed preview without interacting with external URLs.",
                    List.of(), m, w, List.of()
            ));
        }

        if (!trackingPixels.isEmpty()) {
            deduplicatedFindings.put("CNT-PIXEL", new Finding(
                    "CNT-PIXEL", "CONTENT", "LOW",
                    "Hidden Tracking Pixel(s) Detected (" + trackingPixels.size() + ")",
                    "One or more hidden 1x1 or display:none remote images were detected in the HTML body.",
                    Map.of("count", String.valueOf(trackingPixels.size()), "sampleUrl", trackingPixels.get(0).defangedUrl(), "reason", trackingPixels.get(0).reason()),
                    "MEDIUM", "HTML Body Inspector", analyzedAt,
                    "Remote images are blocked in the Visual Preview; note that marketing emails also use open-tracking pixels.",
                    trackingPixels.stream().map(TrackingPixel::defangedUrl).limit(3).toList(),
                    List.of(mitre("T1598.003", "Phishing for Information: Tracking Beacon", "Reconnaissance", "1x1 tracking pixel telemetry.")),
                    5, List.of()
            ));
        }

        // --- 5. LINKS ---
        int deceptiveIdx = 0;
        for (ExtractedLink link : links) {
            if (link.deceptiveMismatch()) {
                deceptiveIdx++;
                String id = String.format("LNK-DECEPTIVE-%02d", deceptiveIdx);
                deduplicatedFindings.put(id, new Finding(
                        id, "LINKS", "CRITICAL",
                        "Deceptive Anchor / Href Domain Mismatch",
                        link.note(),
                        Map.of("displayHost", String.valueOf(link.displayHost()), "targetHost", String.valueOf(link.targetHost()), "defangedUrl", link.defangedUrl()),
                        "HIGH", "Link Analyzer", analyzedAt,
                        "Do not navigate directly; verify destination with SSRF-safe Redirect Trace or sandbox browser.",
                        List.of(link.defangedUrl()),
                        List.of(mitre("T1566.002", "Phishing: Spearphishing Link", "Initial Access", "Deceptive URL anchor mismatch.")),
                        24, List.of()
                ));
            }
            if (link.punycodeHost()) {
                String id = "LNK-PUNY-" + link.targetHost();
                deduplicatedFindings.putIfAbsent(id, new Finding(
                        id, "LINKS", "HIGH",
                        "Punycode / IDN Homograph URL Detected",
                        "URL targets an Internationalized Domain Name (" + link.targetHost() + " -> " + link.decodedHost() + "), potentially spoofing Latin characters.",
                        Map.of("punycode", String.valueOf(link.targetHost()), "unicode", String.valueOf(link.decodedHost()), "url", link.defangedUrl()),
                        "HIGH", "Link Analyzer", analyzedAt,
                        "Verify whether the Unicode characters intentionally imitate a legitimate brand name.",
                        List.of(link.defangedUrl()),
                        List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "IDN homograph domain.")),
                        16, List.of()
                ));
            }
            if (link.urlHaus() != null && link.urlHaus().listed()) {
                String id = "LNK-URLHAUS-" + Math.abs(link.defangedUrl().hashCode());
                deduplicatedFindings.putIfAbsent(id, new Finding(
                        id, "LINKS", "CRITICAL",
                        "URLhaus Listed Malicious URL",
                        "URL is listed in the public abuse.ch URLhaus threat intelligence database.",
                        Map.of("defangedUrl", link.defangedUrl(), "threat", String.valueOf(link.urlHaus().threat()), "status", String.valueOf(link.urlHaus().status())),
                        "HIGH", "URLhaus API", analyzedAt,
                        "Block URL at web proxy/DNS layer and search SIEM logs for user click activity.",
                        List.of(link.defangedUrl()),
                        List.of(mitre("T1566.002", "Phishing: Spearphishing Link", "Initial Access", "Known malicious URLhaus indicator.")),
                        30, List.of()
                ));
            }
        }

        int qrIdx = 0;
        for (QrCodeFinding qr : qrFindings) {
            qrIdx++;
            String id = String.format("LNK-QUISH-%02d", qrIdx);
            deduplicatedFindings.put(id, new Finding(
                    id, "LINKS", qr.containsUrl() ? "HIGH" : "MEDIUM",
                    "Embedded QR Code Payload (Quishing Indicator)",
                    "ZXing image scanner decoded a QR code inside '" + qr.sourceName() + "'.",
                    Map.of("sourceImage", qr.sourceName(), "payload", qr.defangedPayload()),
                    "HIGH", "ZXing Quishing Scanner", analyzedAt,
                    "Inspect decoded QR destination; attackers embed URLs in QR codes to bypass URL-scanning gateways.",
                    List.of(qr.defangedPayload()),
                    List.of(mitre("T1566.002", "Phishing: Spearphishing Link", "Initial Access", "QR-code phishing (Quishing).")),
                    qr.containsUrl() ? 20 : 8, List.of()
            ));
        }

        // --- 6. ATTACHMENTS ---
        int attIdx = 0;
        for (AttachmentInfo att : attachments) {
            attIdx++;
            String safeName = att.filename().replace("\u202E", "[U+202E]");
            if (att.rtloDetected()) {
                deduplicatedFindings.put("ATT-RTLO-" + attIdx, new Finding(
                        "ATT-RTLO-" + attIdx, "ATTACHMENTS", "CRITICAL",
                        "Right-to-Left Override (RTLO) Filename Masquerading",
                        "Attachment filename contains Unicode U+202E character used to reverse displayed text and disguise executable extensions.",
                        Map.of("filename", safeName, "sha256", att.sha256()),
                        "HIGH", "Attachment Analyzer", analyzedAt,
                        "Quarantine immediately and never open outside an isolated malware sandbox.",
                        List.of(att.sha256()),
                        List.of(
                                mitre("T1036.002", "Masquerading: Right-to-Left Override", "Defense Evasion", "Unicode U+202E filename spoofing."),
                                mitre("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access", "Masqueraded email attachment.")
                        ),
                        30, List.of()
                ));
            }
            if (att.zipBombDetected()) {
                deduplicatedFindings.put("ATT-ZIPBOMB-" + attIdx, new Finding(
                        "ATT-ZIPBOMB-" + attIdx, "ATTACHMENTS", "CRITICAL",
                        "Archive Safety Limit Triggered (Potential ZIP Bomb)",
                        att.riskNote(),
                        Map.of("filename", safeName, "sha256", att.sha256(), "sizeBytes", String.valueOf(att.sizeBytes())),
                        "HIGH", "ArchiveSafetyGuard", analyzedAt,
                        "Archive exceeded extraction size, nesting depth, entry count, or compression ratio bounds; quarantine immediately.",
                        List.of(att.sha256()),
                        List.of(mitre("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access", "Archive bomb payload.")),
                        32, List.of()
                ));
            }
            if (att.encryptedZip()) {
                deduplicatedFindings.put("ATT-ENCZIP-" + attIdx, new Finding(
                        "ATT-ENCZIP-" + attIdx, "ATTACHMENTS", "HIGH",
                        "Password-Protected / Encrypted ZIP Archive",
                        "Attachment is an encrypted ZIP archive that prevents automated static inspection of inner payloads.",
                        Map.of("filename", safeName, "sha256", att.sha256()),
                        "HIGH", "ArchiveSafetyGuard", analyzedAt,
                        "Check email body for embedded passwords; detonate only in an isolated sandbox.",
                        List.of(att.sha256()),
                        List.of(
                                mitre("T1027", "Obfuscated Files or Information", "Defense Evasion", "Encrypted archive evasion."),
                                mitre("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access", "Encrypted email attachment.")
                        ),
                        18, List.of()
                ));
            }
            if (att.suspicious() && !att.rtloDetected() && !att.zipBombDetected() && !att.encryptedZip()) {
                deduplicatedFindings.put("ATT-SUSP-" + attIdx, new Finding(
                        "ATT-SUSP-" + attIdx, "ATTACHMENTS", att.doubleExtension() ? "CRITICAL" : "HIGH",
                        (att.doubleExtension() ? "Double-Extension Attachment: " : "High-Risk Attachment: ") + safeName,
                        att.riskNote(),
                        Map.of("filename", safeName, "mimeType", att.contentType(), "sha256", att.sha256()),
                        "HIGH", "Attachment Analyzer", analyzedAt,
                        "Submit SHA-256 hash to enterprise EDR/sandbox before permitting delivery.",
                        List.of(att.sha256()),
                        List.of(mitre("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access", "High-risk file type attached.")),
                        att.doubleExtension() ? 24 : 16, List.of()
                ));
            }
            if (att.virusTotal() != null && att.virusTotal().lookupStatus() == LookupStatus.MALICIOUS) {
                deduplicatedFindings.put("ATT-VT-" + attIdx, new Finding(
                        "ATT-VT-" + attIdx, "ATTACHMENTS", "CRITICAL",
                        "VirusTotal Malicious File Hash (" + safeName + ")",
                        "Attachment SHA-256 flagged malicious by " + att.virusTotal().malicious() + "/" + att.virusTotal().totalEngines() + " VirusTotal engines.",
                        Map.of("filename", safeName, "sha256", att.sha256(), "detections", att.virusTotal().malicious() + "/" + att.virusTotal().totalEngines()),
                        "HIGH", "VirusTotal API v3", analyzedAt,
                        "Block file hash organization-wide via EDR/AV and purge matching emails.",
                        List.of(att.sha256()),
                        List.of(mitre("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access", "Known malicious attachment hash.")),
                        35, List.of()
                ));
            }
            if (att.urlHaus() != null && att.urlHaus().listed()) {
                deduplicatedFindings.put("ATT-URLHAUS-" + attIdx, new Finding(
                        "ATT-URLHAUS-" + attIdx, "ATTACHMENTS", "CRITICAL",
                        "URLhaus Listed Malicious Payload Hash (" + safeName + ")",
                        "Attachment SHA-256 matched a known malware payload in URLhaus.",
                        Map.of("filename", safeName, "sha256", att.sha256(), "threat", String.valueOf(att.urlHaus().threat())),
                        "HIGH", "URLhaus API", analyzedAt,
                        "Block hash immediately and initiate incident response if opened.",
                        List.of(att.sha256()),
                        List.of(mitre("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access", "Known URLhaus malware hash.")),
                        35, List.of()
                ));
            }
        }

        List<Finding> findings = new ArrayList<>(deduplicatedFindings.values());
        List<EvidenceCorrelation> correlations = correlationService.correlate(findings);

        // --- EXPLAINABLE, CORRELATION-AWARE 6-CATEGORY SCORING ---
        Map<String, Integer> categoryRaw = new LinkedHashMap<>();
        categoryRaw.put("Identity", 0);
        categoryRaw.put("Authentication", 0);
        categoryRaw.put("Infrastructure", 0);
        categoryRaw.put("Content", 0);
        categoryRaw.put("Links", 0);
        categoryRaw.put("Attachments", 0);

        Map<String, Integer> categoryCount = new LinkedHashMap<>();
        List<ScoreContribution> breakdown = new ArrayList<>();
        int totalApplied = 0;

        for (Finding f : findings) {
            String catLabel = toDisplayCategory(f.category());
            int seenInCat = categoryCount.getOrDefault(catLabel, 0);
            categoryCount.put(catLabel, seenInCat + 1);

            // Diminishing returns within the same category to avoid over-penalizing repeated manifestations of one issue
            double factor = seenInCat == 0 ? 1.0 : (seenInCat == 1 ? 0.65 : 0.40);
            int applied = Math.max(1, (int) Math.round(f.baseWeight() * factor));
            String note = seenInCat == 0
                    ? "Primary signal in " + catLabel + " (100% weight)"
                    : String.format(Locale.US, "Secondary signal #%d in %s (%.0f%% diminishing weight to prevent double-counting)", seenInCat + 1, catLabel, factor * 100);

            categoryRaw.put(catLabel, Math.min(100, categoryRaw.getOrDefault(catLabel, 0) + f.baseWeight()));
            totalApplied += applied;
            breakdown.add(new ScoreContribution(f.id(), catLabel, f.title(), f.baseWeight(), applied, note));
        }

        // Modest correlation bonus ONLY when multiple independent categories corroborate (+6 per correlation, max +12)
        int corrBonus = Math.min(12, correlations.size() * 6);
        if (corrBonus > 0) {
            totalApplied += corrBonus;
            breakdown.add(new ScoreContribution(
                    "CORR-BONUS", "Correlation",
                    "Multi-category corroboration (" + correlations.size() + " cluster(s))",
                    corrBonus, corrBonus, "Independent signals across multiple forensic domains corroborate risk."
            ));
        }

        int finalScore = Math.min(100, Math.max(0, totalApplied));
        String riskLevel = finalScore >= 75 ? "CRITICAL" : (finalScore >= 50 ? "HIGH" : (finalScore >= 25 ? "MEDIUM" : "LOW"));

        // --- SEPARATE CONFIDENCE ASSESSMENT ---
        ConfidenceEval conf = evaluateConfidence(airGapped, auth, hops, liveDns, rdapChecks, findings, correlations);

        // --- SEPARATE AUTOMATED VERDICT ---
        String automatedVerdict = switch (riskLevel) {
            case "CRITICAL" -> "LIKELY_MALICIOUS";
            case "HIGH" -> "HIGHLY_SUSPICIOUS";
            case "MEDIUM" -> "SUSPICIOUS";
            default -> "BENIGN_LOW_RISK";
        };

        String executiveSummary = buildExecutiveSummary(
                finalScore, riskLevel, conf, automatedVerdict, from, returnPath, auth, rdapChecks, hops, findings, correlations, airGapped
        );

        RiskAssessment assessment = new RiskAssessment(
                finalScore, riskLevel, conf.level(), conf.score(), conf.rationale(),
                automatedVerdict, executiveSummary, categoryRaw, breakdown
        );

        // Aggregate unique MITRE ATT&CK techniques across all findings
        Map<String, MitreTechnique> mitreMap = new LinkedHashMap<>();
        for (Finding f : findings) {
            for (MitreTechnique mt : f.mitreTechniques()) {
                mitreMap.putIfAbsent(mt.id(), mt);
            }
        }

        return new ScoringOutput(findings, correlations, assessment, new ArrayList<>(mitreMap.values()));
    }

    private record ConfidenceEval(String level, int score, String rationale) {}

    private ConfidenceEval evaluateConfidence(
            boolean airGapped,
            AuthResults auth,
            List<ReceivedHop> hops,
            LiveDnsReport liveDns,
            List<RdapDomainInfo> rdapChecks,
            List<Finding> findings,
            List<EvidenceCorrelation> correlations
    ) {
        int score = 45;
        List<String> factors = new ArrayList<>();

        if (!auth.rawAuthenticationHeaders().isEmpty()) {
            score += 15;
            factors.add("receiving MTA Authentication-Results present");
        } else {
            factors.add("no Authentication-Results header");
        }

        if (!hops.isEmpty()) {
            score += 10;
            factors.add(hops.size() + " Received hop(s) available");
        } else {
            score -= 10;
            factors.add("no Received routing chain");
        }

        if (airGapped) {
            score -= 15;
            factors.add("air-gapped mode (external DNS/RDAP/reputation omitted)");
        } else {
            if (liveDns != null && ((liveDns.spf() != null && liveDns.spf().found()) || (liveDns.dmarc() != null && liveDns.dmarc().found()))) {
                score += 12;
                factors.add("live DNS verification succeeded");
            }
            if (rdapChecks.stream().anyMatch(RdapDomainInfo::found)) {
                score += 8;
                factors.add("RDAP registry data retrieved");
            }
        }

        if (!correlations.isEmpty()) {
            score += 10;
            factors.add(correlations.size() + " independent correlation cluster(s)");
        } else if (findings.isEmpty()) {
            score += 5;
        }

        score = Math.max(15, Math.min(95, score));
        String level = score >= 75 ? "HIGH" : (score >= 50 ? "MEDIUM" : "LOW");
        return new ConfidenceEval(level, score, String.join("; ", factors) + ".");
    }

    private String buildExecutiveSummary(
            int score,
            String riskLevel,
            ConfidenceEval conf,
            String automatedVerdict,
            AddressInfo from,
            AddressInfo returnPath,
            AuthResults auth,
            List<RdapDomainInfo> rdapChecks,
            List<ReceivedHop> hops,
            List<Finding> findings,
            List<EvidenceCorrelation> correlations,
            boolean airGapped
    ) {
        String origin = "unknown relay";
        for (ReceivedHop h : hops) {
            for (IpEnrichment ip : h.enrichedIps()) {
                if (!ip.internal()) {
                    String geo = (ip.country() != null && !ip.country().equals("N/A") && !ip.country().equals("AIR-GAPPED") && !ip.country().equals("OFFLINE"))
                            ? " (" + ip.country() + ", " + ip.asn() + ")" : "";
                    origin = ip.ip() + geo;
                    break;
                }
            }
            if (!origin.equals("unknown relay")) break;
        }

        String fromDom = from != null && from.domain() != null ? from.domain() : "unknown";
        String rpDom = returnPath != null && returnPath.domain() != null ? returnPath.domain() : "none";
        String rdapPart = "";
        for (RdapDomainInfo r : rdapChecks) {
            if (r.found() && r.ageDays() != null) {
                rdapPart = String.format(" Live RDAP reports %s age as %d days%s.",
                        r.domain(), r.ageDays(), r.newlyRegistered() ? " (NEWLY REGISTERED <30d)" : "");
                break;
            }
        }
        String corrPart = correlations.isEmpty()
                ? (findings.isEmpty() ? "No anomalous indicators identified." : findings.size() + " isolated finding(s) require review.")
                : correlations.get(0).analystExplanation();

        return String.format(
                "AUTOMATED ASSESSMENT: %s (Risk %d/100 %s | Evidence Confidence: %s %d%%). " +
                        "Originated via %s claiming sender %s (Return-Path: %s); reported auth SPF=%s, DKIM=%s, DMARC=%s.%s %s%s",
                automatedVerdict, score, riskLevel, conf.level(), conf.score(),
                origin, fromDom, rpDom,
                auth.spf().status(), auth.dkim().status(), auth.dmarc().status(),
                rdapPart, corrPart, airGapped ? " [AIR-GAPPED STATIC ONLY]" : ""
        );
    }

    private void checkPunycodeSender(Map<String, Finding> map, String field, AddressInfo info, HeaderEntry hdr, String analyzedAt) {
        if (info == null || !info.present() || info.domain() == null) return;
        if (DomainUtils.isPunycodeOrIdn(info.domain())) {
            String decoded = DomainUtils.decodePunycode(info.domain());
            String id = "IDN-PUNY-" + field.toUpperCase(Locale.ROOT);
            map.put(id, new Finding(
                    id, "IDENTITY", "HIGH",
                    "Punycode / IDN Homograph Domain in " + field,
                    field + " header uses an Internationalized Domain Name (" + info.domain() + " -> " + decoded + ") which may mimic a trusted brand.",
                    Map.of("header", field, "punycode", info.domain(), "unicode", decoded),
                    "HIGH", "RFC 5322 Headers", analyzedAt,
                    "Inspect Unicode characters carefully for Cyrillic/Greek homoglyphs.",
                    List.of(info.domain()),
                    List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "IDN homograph sender domain.")),
                    18, EmailHeaderUtils.lineRange(hdr)
            ));
        }
    }

    private void addAuthFinding(Map<String, Finding> map, String id, AuthProtocolStatus status, int failW, int warnW, List<Integer> lines, String analyzedAt) {
        if ("PASS".equalsIgnoreCase(status.level())) return;
        boolean isFail = "FAIL".equalsIgnoreCase(status.level());
        map.put(id, new Finding(
                id, "AUTHENTICATION", isFail ? "HIGH" : "LOW",
                status.protocol() + (isFail ? " Authentication Failure (" + status.status() + ")" : " Missing / Unverified (" + status.status() + ")"),
                isFail
                        ? "Receiving infrastructure reported " + status.protocol() + "=" + status.status() + ", indicating failed sender authorization or alignment."
                        : "Receiving infrastructure reported " + status.protocol() + "=" + status.status() + " (no passing record observed).",
                Map.of("protocol", status.protocol(), "status", status.status(), "rawSegment", status.details() != null ? status.details() : ""),
                isFail ? "HIGH" : "MEDIUM",
                status.sourceHeader() != null ? status.sourceHeader() : "Authentication-Results",
                analyzedAt,
                "Correlate with live DNS policy and originating relay IP authorization.",
                List.of(),
                isFail ? List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Failed " + status.protocol() + " check.")) : List.of(),
                isFail ? failW : warnW, lines
        ));
    }

    private String toDisplayCategory(String cat) {
        return switch (cat.toUpperCase(Locale.ROOT)) {
            case "IDENTITY" -> "Identity";
            case "AUTHENTICATION" -> "Authentication";
            case "INFRASTRUCTURE" -> "Infrastructure";
            case "CONTENT" -> "Content";
            case "LINKS" -> "Links";
            case "ATTACHMENTS" -> "Attachments";
            default -> "Content";
        };
    }

    private MitreTechnique mitre(String id, String name, String tactic, String desc) {
        String path = id.replace('.', '/');
        return new MitreTechnique(id, name, tactic, desc, "https://attack.mitre.org/techniques/" + path + "/");
    }

    private List<Integer> buildLineRange(int start, int end) {
        if (start <= 0) return List.of();
        List<Integer> list = new ArrayList<>();
        for (int i = start; i <= end; i++) list.add(i);
        return list;
    }

    private List<Integer> dedupeLines(List<Integer> lines) {
        return new ArrayList<>(new LinkedHashSet<>(lines));
    }
}
