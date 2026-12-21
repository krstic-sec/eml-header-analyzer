package com.eml.analyzer.service;

import com.eml.analyzer.analyzer.PhishingContentAnalyzer;
import com.eml.analyzer.analyzer.PhishingContentAnalyzer.BillingLureMatch;
import com.eml.analyzer.analyzer.PhishingContentAnalyzer.BrandImpersonationMatch;
import com.eml.analyzer.analyzer.PhishingContentAnalyzer.BrandReference;
import com.eml.analyzer.analyzer.PhishingContentAnalyzer.MobileConfigMatch;
import com.eml.analyzer.analyzer.PhishingContentAnalyzer.PhishingContentSignals;
import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuthProtocolStatus;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.AuthState;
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
import java.util.Optional;
import java.util.Set;

/**
 * Explainable, deterministic Forensic Scoring Engine (Phase 2 Section 8):
 *
 * <ul>
 *   <li><b>Risk (0–100):</b> Measures how dangerous the observed positive threat indicators are across
 *       6 categories (Identity, Authentication, Infrastructure, Content, Links, Attachments) using
 *       within-category diminishing returns ({@code 1.0}, {@code 0.65}, {@code 0.40}) and a bounded
 *       multi-category correlation bonus ({@code +6} per cluster, max {@code +12}). Missing, unevaluated,
 *       unconfigured, air-gapped, or timed-out checks carry {@code 0} risk weight and never inflate or
 *       reduce the threat score.</li>
 *   <li><b>Confidence (15–95%):</b> Measures how strongly the available verified evidence supports
 *       the risk assessment.</li>
 *   <li><b>Coverage (0–100%):</b> Measures what fraction of applicable forensic checks completed with
 *       definitive telemetry.</li>
 *   <li><b>Automated Verdict:</b> Distinguishes {@code BENIGN_LOW_RISK} (verified low risk) from
 *       {@code UNVERIFIED_LOW_RISK} (no anomalies observed, but DNS/authentication verification was
 *       unavailable or incomplete).</li>
 * </ul>
 */
@Service
public class RiskScoringService {

    private static final List<String> SUSPICIOUS_MAILERS = List.of(
            "phpmailer", "php/", "bulkmail", "sendblaster", "swiftmailer",
            "massmailer", "python", "curl", "leaf", "kingmailer", "anonymailer"
    );

    private final EvidenceCorrelationService correlationService;
    private final PhishingContentAnalyzer phishingAnalyzer = new PhishingContentAnalyzer();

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
        return evaluate(headers, from, returnPath, replyTo, domainWarnings, auth, dkimVerifications, arcValidation,
                liveDns, rdapChecks, hops, links, trackingPixels, qrFindings, attachments, multipartMismatch,
                multipartSimilarity, htmlFindings, fakeReplyThread, airGapped, analyzedAt, PhishingContentSignals.empty());
    }

    /**
     * Full evaluation including content-level phishing detectors ({@code CNT-BRAND-IMPERSONATION},
     * {@code CNT-BILLING-LURE}). {@code ATT-MOBILECONFIG} only needs attachment metadata and is evaluated in both overloads.
     */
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
            String analyzedAt,
            PhishingContentSignals contentSignals
    ) {
        PhishingContentSignals signals = contentSignals != null ? contentSignals : PhishingContentSignals.empty();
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

        // Multiple From headers check (RFC 5322 §3.6.2 / RFC 7489 §6.6.1 header-injection spoofing)
        List<HeaderEntry> allFromHeaders = EmailHeaderUtils.findAllHeaderEntries(headers, "From");
        if (allFromHeaders.size() > 1) {
            List<Integer> lines = new ArrayList<>();
            allFromHeaders.forEach(h -> lines.addAll(EmailHeaderUtils.lineRange(h)));
            deduplicatedFindings.put("IDN-MULTI-FROM", new Finding(
                    "IDN-MULTI-FROM", "IDENTITY", "CRITICAL",
                    "Multiple RFC 5322 From Headers (" + allFromHeaders.size() + " instances)",
                    "Message contains multiple From header fields, violating RFC 5322 §3.6.2 and enabling MUA vs gateway parser differential spoofing.",
                    Map.of("count", String.valueOf(allFromHeaders.size()),
                            "firstFrom", allFromHeaders.get(0).value(),
                            "secondFrom", allFromHeaders.get(1).value()),
                    "HIGH", "RFC 5322 Header Validator", analyzedAt,
                    "Reject or quarantine messages containing duplicate From header fields per RFC 7489 §6.6.1.",
                    List.of(),
                    List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Duplicate From header spoofing.")),
                    26, dedupeLines(lines)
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

        // --- 2. AUTHENTICATION (INDEPENDENT FIRST, DEDUPLICATED AGAINST HISTORICAL MTA HEADERS; MISSING = 0 RISK) ---
        List<Integer> authLines = EmailHeaderUtils.lineRange(authHdr);
        HeaderEntry dkimHdr = EmailHeaderUtils.findFirstHeaderEntry(headers, "DKIM-Signature");

        // 2a. Independent Cryptographic DKIM Verification (RFC 6376)
        boolean independentDkimFailed = false;
        for (DkimVerificationResult dkim : dkimVerifications) {
            String dst = dkim.status();
            if ("BODY_HASH_MISMATCH".equals(dst)
                    || "SIGNATURE_FAILED".equals(dst)
                    || "SIGNATURE_INVALID".equals(dst)
                    || "MALFORMED_SIGNATURE".equals(dst)
                    || "KEY_REVOKED".equals(dst)
                    || "INVALID_PUBLIC_KEY".equals(dst)) {
                independentDkimFailed = true;
                deduplicatedFindings.putIfAbsent("AUTH-DKIM-CRYPTO", new Finding(
                        "AUTH-DKIM-CRYPTO", "AUTHENTICATION", "HIGH",
                        "Independent Cryptographic DKIM Failure (" + dst + ")",
                        dkim.detail(),
                        Map.of("selector", dkim.selector(), "domain", dkim.domain(), "algorithm", dkim.algorithm(),
                                "bodyHashVerified", String.valueOf(dkim.bodyHashVerified()),
                                "signatureVerified", String.valueOf(dkim.signatureVerified()),
                                "provenance", "INDEPENDENT_VERIFICATION"),
                        "HIGH", "Local Cryptographic Verifier (RFC 6376)", analyzedAt,
                        "Message headers or body were modified after signing, key is revoked/invalid, or the DKIM-Signature is forged.",
                        dkim.domain().isEmpty() ? List.of() : List.of(dkim.domain()),
                        List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Failed cryptographic DKIM verification.")),
                        16, EmailHeaderUtils.lineRange(dkimHdr)
                ));
            } else if ("KEY_NOT_FOUND".equals(dst) || "UNSUPPORTED_ALGORITHM".equals(dst)) {
                independentDkimFailed = true;
                deduplicatedFindings.putIfAbsent("AUTH-DKIM-NOKEY", new Finding(
                        "AUTH-DKIM-NOKEY", "AUTHENTICATION", "MEDIUM",
                        "VERIFIED".equals(dst) ? "" : ("UNSUPPORTED_ALGORITHM".equals(dst)
                                ? "Unsupported DKIM Algorithm (" + dkim.algorithm() + ")"
                                : "DKIM Public Key Missing in DNS (" + dkim.selector() + "._domainkey." + dkim.domain() + ")"),
                        dkim.detail(),
                        Map.of("selector", dkim.selector(), "domain", dkim.domain(), "status", dst, "provenance", "INDEPENDENT_VERIFICATION"),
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

        // 2b. Independent RFC 7208 SPF Evaluation
        boolean independentSpfFailed = false;
        if (liveDns != null && liveDns.spf() != null) {
            AuthState indSpf = AuthState.fromIndependentSpf(liveDns.spf());
            if (indSpf == AuthState.FAIL || indSpf == AuthState.PERMERROR || indSpf == AuthState.SOFTFAIL) {
                independentSpfFailed = true;
                boolean hardFail = (indSpf == AuthState.FAIL || indSpf == AuthState.PERMERROR);
                deduplicatedFindings.put("AUTH-SPF-EVAL", new Finding(
                        "AUTH-SPF-EVAL", "AUTHENTICATION", hardFail ? "HIGH" : "MEDIUM",
                        "Independent RFC 7208 SPF Evaluation " + (hardFail ? "Failure (" : "SoftFail (") + indSpf.name() + ")",
                        liveDns.spf().evaluationNote() != null ? liveDns.spf().evaluationNote() : "SPF evaluation returned " + indSpf.name(),
                        Map.of("domain", String.valueOf(liveDns.spf().evaluatedDomain()),
                                "clientIp", String.valueOf(liveDns.spf().evaluatedClientIp()),
                                "standardizedState", indSpf.name(),
                                "dnsLookups", liveDns.spf().dnsLookupCount() + "/10",
                                "provenance", "INDEPENDENT_VERIFICATION"),
                        "HIGH", "Independent SPF Evaluator (RFC 7208)", analyzedAt,
                        hardFail
                                ? "Originating relay IP is unauthorized by the domain's published SPF record, or the SPF policy is invalid."
                                : "Originating relay IP matched ~all SoftFail transition policy; correlate with DKIM and DMARC alignment.",
                        liveDns.spf().evaluatedDomain() != null ? List.of(liveDns.spf().evaluatedDomain()) : List.of(),
                        hardFail ? List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Failed RFC 7208 SPF evaluation.")) : List.of(),
                        hardFail ? 18 : 10, EmailHeaderUtils.lineRange(rpHdr != null ? rpHdr : fromHdr)
                ));
            }
        }

        // 2c. Independent RFC 7489 DMARC Evaluation (skip IDN-MULTI-FROM duplicate when multiple From already scored)
        boolean independentDmarcFailed = false;
        DmarcEvaluationResult dmarcEval = auth.dmarcEvaluation();
        if (dmarcEval != null && !deduplicatedFindings.containsKey("IDN-MULTI-FROM")) {
            AuthState indDmarc = AuthState.fromIndependentDmarc(dmarcEval);
            if (indDmarc == AuthState.FAIL || indDmarc == AuthState.PERMERROR || indDmarc == AuthState.INVALID) {
                independentDmarcFailed = true;
                deduplicatedFindings.put("AUTH-DMARC-EVAL", new Finding(
                        "AUTH-DMARC-EVAL", "AUTHENTICATION", "HIGH",
                        "Independent RFC 7489 DMARC Evaluation Failure (" + indDmarc.name() + ")",
                        dmarcEval.explanation(),
                        Map.of("fromDomain", String.valueOf(dmarcEval.fromDomain()),
                                "effectivePolicy", String.valueOf(dmarcEval.effectivePolicy()),
                                "spfAligned", String.valueOf(dmarcEval.spfAligned()),
                                "dkimAligned", String.valueOf(dmarcEval.dkimAligned()),
                                "provenance", "INDEPENDENT_VERIFICATION"),
                        "HIGH", "Independent DMARC Evaluator (RFC 7489)", analyzedAt,
                        "Message failed DMARC identifier alignment against the published domain policy.",
                        dmarcEval.fromDomain() != null ? List.of(dmarcEval.fromDomain()) : List.of(),
                        List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Failed RFC 7489 DMARC alignment.")),
                        20, EmailHeaderUtils.lineRange(fromHdr)
                ));
            } else if (!dmarcEval.spfDmarcPass() && !dmarcEval.dkimDmarcPass()
                    && (dmarcEval.spfAuthenticated() || dmarcEval.dkimAuthenticated())) {
                deduplicatedFindings.putIfAbsent("AUTH-ALIGN-MISMATCH", new Finding(
                        "AUTH-ALIGN-MISMATCH", "AUTHENTICATION", "MEDIUM",
                        "SPF/DKIM Passed on Unaligned Third-Party Domain",
                        dmarcEval.explanation(),
                        Map.of("fromDomain", String.valueOf(dmarcEval.fromDomain()),
                                "spfDomain", String.valueOf(dmarcEval.spfIdentityDomain()),
                                "dkimDomains", dmarcEval.authenticatedDkimDomains().toString(),
                                "provenance", "INDEPENDENT_VERIFICATION"),
                        "HIGH", "Independent DMARC Evaluator (RFC 7489)", analyzedAt,
                        "Passing SPF or DKIM on an attacker-controlled or unaligned ESP domain does not authenticate the claimed From domain.",
                        dmarcEval.fromDomain() != null ? List.of(dmarcEval.fromDomain()) : List.of(),
                        List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Unaligned authentication pass.")),
                        12, EmailHeaderUtils.lineRange(fromHdr)
                ));
            }
        }

        // 2d. Historical MTA Authentication-Results (scored ONLY for definite FAIL/SOFTFAIL/PERMERROR/INVALID
        //     when not already scored by Independent Verification — never penalizing NONE/NOT_EVALUATED/TEMPERROR!)
        if (!independentSpfFailed) {
            addMtaAuthFinding(deduplicatedFindings, "AUTH-SPF", auth.spf(), 18, 10, authLines, analyzedAt);
        }
        if (!independentDkimFailed) {
            addMtaAuthFinding(deduplicatedFindings, "AUTH-DKIM", auth.dkim(), 14, 8, authLines, analyzedAt);
        }
        if (!independentDmarcFailed && !deduplicatedFindings.containsKey("IDN-MULTI-FROM")) {
            addMtaAuthFinding(deduplicatedFindings, "AUTH-DMARC", auth.dmarc(), 20, 10, authLines, analyzedAt);
        }

        // Informational (0-weight) telemetry notices when historical MTA headers or live DNS checks are absent/unavailable
        if (auth.rawAuthenticationHeaders().isEmpty() && auth.spf().sourceHeader() == null) {
            deduplicatedFindings.put("AUTH-HDR-MISSING", new Finding(
                    "AUTH-HDR-MISSING", "AUTHENTICATION", "INFO",
                    "No Receiving-MTA Authentication-Results Header Present",
                    "Message contains no historical Authentication-Results or Received-SPF header (0 risk points added; reflected in Coverage & Confidence).",
                    Map.of("header", "Authentication-Results", "observed", "<missing>", "riskImpact", "0 (telemetry gap only)"),
                    "HIGH", "RFC 8601 Header Inspector", analyzedAt,
                    "Rely on EML.FORENSICS independent cryptographic DKIM, SPF, and DMARC verification rather than historical MTA headers.",
                    List.of(), List.of(), 0, List.of()
            ));
        }

        if (!airGapped && liveDns != null) {
            boolean spfDnsFailed = liveDns.spf() != null && "TEMPERROR".equalsIgnoreCase(liveDns.spf().evaluationResult());
            boolean dmarcDnsFailed = liveDns.dmarc() != null && "LOOKUP_FAILED".equalsIgnoreCase(liveDns.dmarc().status());
            boolean dkimDnsFailed = liveDns.dkimKeys() != null && liveDns.dkimKeys().stream().anyMatch(DkimKey -> DkimKey.lookupFailed());
            if (spfDnsFailed || dmarcDnsFailed || dkimDnsFailed) {
                deduplicatedFindings.put("AUTH-DNS-UNAVAILABLE", new Finding(
                        "AUTH-DNS-UNAVAILABLE", "AUTHENTICATION", "INFO",
                        "Live DNS Authentication Lookup Degraded or Timed Out",
                        "One or more live DNS queries experienced a transient failure/timeout (0 risk points added; lowers Coverage & Confidence so unavailable DNS is never equated with passing verification).",
                        Map.of("spfTempError", String.valueOf(spfDnsFailed),
                                "dmarcLookupFailed", String.valueOf(dmarcDnsFailed),
                                "dkimKeyLookupFailed", String.valueOf(dkimDnsFailed)),
                        "HIGH", "Live DNS Forensics", analyzedAt,
                        "Re-run online verification when DNS resolver connectivity is restored.",
                        List.of(), List.of(), 0, List.of()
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
                && "none".equalsIgnoreCase(liveDns.dmarc().policy())
                && (dmarcEval == null || !"PASS".equalsIgnoreCase(dmarcEval.evaluationResult()))) {
            deduplicatedFindings.put("AUTH-DNS-DMARC-NONE", new Finding(
                    "AUTH-DNS-DMARC-NONE", "AUTHENTICATION", "LOW",
                    "Permissive Live DMARC Policy (p=none) Without Aligned Pass",
                    "Sender domain publishes a monitoring-only DMARC policy (p=none) and message did not achieve verified DMARC PASS.",
                    Map.of("queryHost", String.valueOf(liveDns.dmarc().queryDomain()), "policy", "p=none"),
                    "HIGH", "Live DNS TXT", analyzedAt,
                    "Treat unverified senders on p=none domains with caution.",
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
                    "INF-HOPS-MISSING", "INFRASTRUCTURE", "INFO",
                    "Missing Received Routing Headers",
                    "No Received headers found to reconstruct SMTP transit infrastructure (0 risk points; reduces Coverage & Confidence).",
                    Map.of("receivedHopCount", "0", "riskImpact", "0 (telemetry gap only)"),
                    "HIGH", "RFC 5322 Headers", analyzedAt,
                    "Obtain original raw .eml directly from mail gateway rather than a client-exported draft copy.",
                    List.of(), List.of(), 0, List.of()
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
            int w = "CRITICAL".equals(hf.severity()) ? 20
                    : ("HIGH".equals(hf.severity()) ? 14
                    : ("MEDIUM".equals(hf.severity()) ? 6 : ("INFO".equals(hf.severity()) ? 0 : 3)));
            List<MitreTechnique> m = hf.code().contains("PASSWORD") || hf.code().contains("FORM")
                    ? List.of(mitre("T1598", "Phishing for Information", "Reconnaissance", "Embedded HTML credential form."))
                    : (w >= 6 ? List.of(mitre("T1027", "Obfuscated Files or Information", "Defense Evasion", "HTML/MIME obfuscation or structural anomaly.")) : List.of());
            deduplicatedFindings.putIfAbsent(id, new Finding(
                    id, "CONTENT", hf.severity(), hf.title(), hf.detail(),
                    Map.of("code", hf.code(), "snippet", hf.snippet() != null ? hf.snippet() : ""),
                    "HIGH", "MIME & HTML Body Inspector", analyzedAt,
                    "Inspect structure and rendered HTML inside the sandboxed preview without interacting with external URLs.",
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

        // 4b. Brand vs. sender-domain mismatch (one consolidated finding regardless of how many brands/surfaces matched)
        List<BrandReference> brandRefs = phishingAnalyzer.detectBrandReferences(signals, attachments);
        Optional<BrandImpersonationMatch> brandMatch = phishingAnalyzer.detectBrandImpersonation(signals, attachments, from);
        brandMatch.ifPresent(bm -> {
            Map<String, String> ev = new LinkedHashMap<>();
            ev.put("detectedBrands", String.join(", ", bm.brandNames()));
            ev.put("matchedSurfaces", String.join("; ", bm.brands().stream()
                    .map(r -> r.brand() + ": " + String.join(", ", r.surfaces())).toList()));
            ev.put("fromDomain", String.valueOf(bm.fromDomain()));
            ev.put("registrableFromDomain", String.valueOf(bm.registrableFromDomain()));
            ev.put("officialDomainsSample", bm.officialDomainSample().toString());
            ev.put("scoringNote", "CONTENT category, base weight 24 (single consolidated finding; diminishing returns apply)");
            deduplicatedFindings.put("CNT-BRAND-IMPERSONATION", new Finding(
                    "CNT-BRAND-IMPERSONATION", "CONTENT", "HIGH",
                    "Brand Referenced From Non-Official Sender Domain (" + String.join(", ", bm.brandNames())
                            + " vs " + bm.registrableFromDomain() + ")",
                    bm.explanation(),
                    ev,
                    "MEDIUM", "Brand / Sender-Domain Analyzer", analyzedAt,
                    "Do not act on this message. Verify any request by independently opening the brand's official website"
                            + " or application (typed manually or from a trusted bookmark), never via links or contacts in the email.",
                    bm.registrableFromDomain() != null ? List.of(bm.registrableFromDomain()) : List.of(),
                    List.of(
                            mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Brand referenced from an unrelated sender domain."),
                            mitre("T1566", "Phishing", "Initial Access", "Brand impersonation lure.")
                    ),
                    24, EmailHeaderUtils.lineRange(fromHdr)
            ));
        });

        // 4c. Billing / account-update lure (requires corroborating sender/auth inconsistency)
        Optional<BillingLureMatch> lureMatch = phishingAnalyzer.detectBillingLure(
                signals, from, domainWarnings, auth, dkimVerifications, liveDns, brandMatch, brandRefs);
        lureMatch.ifPresent(lm -> {
            Map<String, String> ev = new LinkedHashMap<>();
            ev.put("lurePhrases", String.join(", ", lm.phrases()));
            ev.put("strongInconsistencies", lm.strongInconsistencies().isEmpty() ? "none" : String.join("; ", lm.strongInconsistencies()));
            ev.put("contextualWeaknesses", lm.contextualWeaknesses().isEmpty() ? "none" : String.join("; ", lm.contextualWeaknesses()));
            ev.put("severityBasis", "HIGH".equals(lm.severity())
                    ? "HIGH: corroborated by brand impersonation, sender-domain mismatch, or definite authentication failure"
                    : "MEDIUM: corroborated only by contextual DMARC weakness");
            ev.put("scoringNote", "CONTENT category, base weight " + lm.baseWeight() + " (diminishing returns apply after other CONTENT findings)");
            deduplicatedFindings.put("CNT-BILLING-LURE", new Finding(
                    "CNT-BILLING-LURE", "CONTENT", lm.severity(),
                    "Billing / Account-Update Lure With Sender Inconsistency",
                    lm.explanation(),
                    ev,
                    "HIGH".equals(lm.severity()) ? "HIGH" : "MEDIUM", "Content Lure Analyzer", analyzedAt,
                    "Do not follow payment or account-update links from this email. Access the service through its"
                            + " independently verified official website or application to review billing status.",
                    List.of(),
                    List.of(
                            mitre("T1566", "Phishing", "Initial Access", "Billing / account-suspension lure."),
                            mitre("T1598", "Phishing for Information", "Reconnaissance", "Payment-information harvesting pretext.")
                    ),
                    lm.baseWeight(), EmailHeaderUtils.lineRange(subjHdr)
            ));
        });

        // --- 5. LINKS ---
        int deceptiveIdx = 0;
        int credUriIdx = 0;
        boolean entityLinkNoted = false;
        for (ExtractedLink link : links) {
            if (link.deceptiveMismatch()) {
                deceptiveIdx++;
                String id = String.format("LNK-DECEPTIVE-%02d", deceptiveIdx);
                deduplicatedFindings.put(id, new Finding(
                        id, "LINKS", "CRITICAL",
                        "Deceptive Anchor / Href Domain Mismatch",
                        link.note(),
                        Map.of("visibleUrl", String.valueOf(link.visibleUrl() != null ? link.visibleUrl() : link.displayText()),
                                "displayHost", String.valueOf(link.displayHost()),
                                "targetHost", String.valueOf(link.targetHost()),
                                "defangedUrl", link.defangedUrl()),
                        "HIGH", "Link Analyzer", analyzedAt,
                        "Do not navigate directly; verify actual hyperlink destination rather than visible anchor text.",
                        List.of(link.defangedUrl()),
                        List.of(mitre("T1566.002", "Phishing: Spearphishing Link", "Initial Access", "Deceptive URL anchor mismatch.")),
                        24, List.of()
                ));
            } else if (link.embeddedCredentials()) {
                // Deduplicated: only emit separate LNK-CREDENTIAL if not already scored as LNK-DECEPTIVE on the same link
                credUriIdx++;
                String id = String.format("LNK-CREDENTIAL-%02d", credUriIdx);
                deduplicatedFindings.put(id, new Finding(
                        id, "LINKS", "HIGH",
                        "Embedded Authority Credentials ('@' Host Spoofing) in URL",
                        link.note(),
                        Map.of("targetHost", String.valueOf(link.targetHost()), "defangedUrl", link.defangedUrl()),
                        "HIGH", "Link Analyzer", analyzedAt,
                        "Text before '@' in URL authority is treated as username/userinfo; the actual network destination is " + link.targetHost() + ".",
                        List.of(link.defangedUrl()),
                        List.of(
                                mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Embedded URL authority credentials."),
                                mitre("T1566.002", "Phishing: Spearphishing Link", "Initial Access", "Obfuscated phishing URL.")
                        ),
                        20, List.of()
                ));
            } else if (link.entityDecoded() && !entityLinkNoted) {
                entityLinkNoted = true;
                deduplicatedFindings.put("LNK-ENTITY-OBF", new Finding(
                        "LNK-ENTITY-OBF", "LINKS", "LOW",
                        "HTML Character-Entity Encoded Hyperlink Destination",
                        "Hyperlink destination encoded characters using HTML character references (decoded for inspection).",
                        Map.of("targetHost", String.valueOf(link.targetHost()), "defangedUrl", link.defangedUrl()),
                        "MEDIUM", "Link Analyzer", analyzedAt,
                        "Verify whether character-entity encoding in href was generated by a template or used to evade static URL filters.",
                        List.of(link.defangedUrl()),
                        List.of(mitre("T1027", "Obfuscated Files or Information", "Defense Evasion", "HTML entity-encoded URL.")),
                        6, List.of()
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
                        id, "LNK-URLHAUS".equals(id) ? "LINKS" : "LINKS", "CRITICAL",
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
        Optional<MobileConfigMatch> mobileConfig = phishingAnalyzer.detectMobileConfig(attachments);
        int attIdx = 0;
        for (AttachmentInfo att : attachments) {
            attIdx++;
            String safeName = att.filename().replace("\u202E", "[U+202E]");
            // Apple configuration profiles are scored once via the consolidated ATT-MOBILECONFIG finding below;
            // suppress the generic ATT-SUSP high-risk-extension finding for the same indicator.
            boolean specificHighSignalScored = PhishingContentAnalyzer.isMobileConfigFilename(att.filename())
                    || PhishingContentAnalyzer.isMobileConfigFilename(att.declaredFilename());

            if (att.rtloDetected()) {
                specificHighSignalScored = true;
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
                specificHighSignalScored = true;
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
                specificHighSignalScored = true;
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
            if (att.contentTypeMismatch() && !att.doubleExtension()) {
                specificHighSignalScored = true;
                boolean execOrHtml = "application/x-dosexec".equals(att.detectedMimeType())
                        || "application/x-elf".equals(att.detectedMimeType())
                        || "application/x-ms-shortcut".equals(att.detectedMimeType())
                        || "text/html".equals(att.detectedMimeType());
                deduplicatedFindings.put("ATT-MISMATCH-" + attIdx, new Finding(
                        "ATT-MISMATCH-" + attIdx, "ATTACHMENTS", execOrHtml ? "CRITICAL" : "HIGH",
                        "Attachment Magic-Byte / Content-Type Masquerading (" + safeName + ")",
                        att.riskNote(),
                        Map.of("filename", safeName, "declaredMime", att.contentType(),
                                "detectedMagicMime", String.valueOf(att.detectedMimeType()), "sha256", att.sha256()),
                        "HIGH", "Attachment Magic-Byte Inspector", analyzedAt,
                        "File payload header bytes contradict declared MIME type or extension; quarantine and inspect in sandbox.",
                        List.of(att.sha256()),
                        List.of(
                                mitre("T1036.008", "Masquerading: Masquerade File Type", "Defense Evasion", "Payload magic bytes contradict declared Content-Type."),
                                mitre("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access", "Masqueraded attachment.")
                        ),
                        execOrHtml ? 26 : 18, List.of()
                ));
            }
            if (att.duplicateFilename()) {
                deduplicatedFindings.put("ATT-DUPNAME-" + attIdx, new Finding(
                        "ATT-DUPNAME-" + attIdx, "ATTACHMENTS", "MEDIUM",
                        "Duplicate Attachment Filename Across MIME Parts (" + safeName + ")",
                        "Multiple attachments in the same message share the filename '" + safeName + "', a MIME parser ambiguity / payload-shadowing vector.",
                        Map.of("filename", safeName, "sha256", att.sha256()),
                        "HIGH", "Attachment Analyzer", analyzedAt,
                        "Inspect every MIME part individually by SHA-256 hash rather than relying on filename display.",
                        List.of(att.sha256()),
                        List.of(mitre("T1036", "Masquerading", "Defense Evasion", "Duplicate MIME attachment filename shadowing.")),
                        10, List.of()
                ));
            }
            if (att.suspicious() && !specificHighSignalScored && !att.duplicateFilename()) {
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

        mobileConfig.ifPresent(mc -> {
            List<String> names = mc.filenames().stream().map(n -> n.replace("\u202E", "[U+202E]")).toList();
            Map<String, String> ev = new LinkedHashMap<>();
            ev.put("filenames", String.join(", ", names));
            ev.put("sha256", String.join(", ", mc.sha256s()));
            ev.put("detectionBasis", "Case-insensitive .mobileconfig filename suffix from parsed MIME metadata (independent of declared Content-Type)");
            ev.put("handling", "Profile bytes were hashed only; never parsed as configuration, installed, or executed");
            deduplicatedFindings.put("ATT-MOBILECONFIG", new Finding(
                    "ATT-MOBILECONFIG", "ATTACHMENTS", "HIGH",
                    "Apple Configuration Profile Attachment (" + String.join(", ", names) + ")",
                    "Attachment '" + String.join("', '", names) + "' is an Apple configuration profile (.mobileconfig)."
                            + " Installing a profile can modify device configuration and may be abused to manipulate mail,"
                            + " calendar, contact, network/VPN/proxy, certificate (trusted root CA), or account-related settings,"
                            + " enabling traffic interception or persistent account compromise.",
                    ev,
                    "HIGH", "Attachment Analyzer", analyzedAt,
                    "Do not install the profile unless its origin and contents have been independently verified by a"
                            + " trusted administrator or organization.",
                    mc.sha256s(),
                    List.of(mitre("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access", "Malicious Apple configuration profile attachment.")),
                    34, List.of()
            ));
        });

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
            if (f.baseWeight() <= 0) {
                // Informational / missing-telemetry finding: contributes 0 risk points and does NOT consume diminishing-return slots
                breakdown.add(new ScoreContribution(
                        f.id(), catLabel, f.title(), 0, 0,
                        "Informational / telemetry availability notice (0 risk points — missing or unavailable checks affect Coverage & Confidence, never Risk)"
                ));
                continue;
            }

            int seenInCat = categoryCount.getOrDefault(catLabel, 0);
            categoryCount.put(catLabel, seenInCat + 1);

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

        // --- SEPARATE COVERAGE & CONFIDENCE ASSESSMENTS ---
        CoverageEval cov = evaluateCoverage(
                headers, from, hops, dkimVerifications, auth, liveDns, rdapChecks, links, attachments, htmlFindings, airGapped
        );
        ConfidenceEval conf = evaluateConfidence(
                airGapped, auth, dkimVerifications, hops, liveDns, rdapChecks, links, attachments, findings, correlations, cov
        );

        // --- SEPARATE AUTOMATED VERDICT (NEVER EQUATING UNAVAILABLE DNS WITH PASSED CHECKS) ---
        AuthState indSpfState = AuthState.fromIndependentSpf(liveDns != null ? liveDns.spf() : null);
        AuthState indDkimState = AuthState.fromIndependentDkimList(dkimVerifications);
        AuthState indDmarcState = AuthState.fromIndependentDmarc(auth.dmarcEvaluation());
        boolean authVerificationUnavailable = indDmarcState == AuthState.UNAVAILABLE
                || indDmarcState == AuthState.NOT_EVALUATED
                || indSpfState == AuthState.TEMPERROR
                || indSpfState == AuthState.UNAVAILABLE
                || indDkimState == AuthState.UNAVAILABLE;

        String automatedVerdict = switch (riskLevel) {
            case "CRITICAL" -> "LIKELY_MALICIOUS";
            case "HIGH" -> "HIGHLY_SUSPICIOUS";
            case "MEDIUM" -> "SUSPICIOUS";
            default -> (authVerificationUnavailable || cov.score() < 50 || conf.score() < 50)
                    ? "UNVERIFIED_LOW_RISK"
                    : "BENIGN_LOW_RISK";
        };

        String executiveSummary = buildExecutiveSummary(
                finalScore, riskLevel, conf, cov, automatedVerdict, from, returnPath, auth, dkimVerifications, liveDns, rdapChecks, hops, findings, correlations, airGapped
        );

        RiskAssessment assessment = new RiskAssessment(
                finalScore, riskLevel, conf.level(), conf.score(), conf.rationale(),
                automatedVerdict, executiveSummary, categoryRaw, breakdown,
                cov.level(), cov.score(), cov.completed(), cov.total(), cov.rationale()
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

    private record CoverageEval(String level, int score, int completed, int total, String rationale) {}
    private record ConfidenceEval(String level, int score, String rationale) {}

    private CoverageEval evaluateCoverage(
            List<HeaderEntry> headers,
            AddressInfo from,
            List<ReceivedHop> hops,
            List<DkimVerificationResult> dkimVerifications,
            AuthResults auth,
            LiveDnsReport liveDns,
            List<RdapDomainInfo> rdapChecks,
            List<ExtractedLink> links,
            List<AttachmentInfo> attachments,
            List<HtmlObfuscationFinding> htmlFindings,
            boolean airGapped
    ) {
        int completed = 0;
        int total = 0;
        List<String> ok = new ArrayList<>();
        List<String> missed = new ArrayList<>();

        // 1. RFC 5322 Headers
        total++;
        if (headers != null && !headers.isEmpty()) {
            completed++;
            ok.add("RFC5322 headers");
        } else {
            missed.add("RFC5322 headers");
        }

        // 2. SMTP Received routing hops
        total++;
        if (hops != null && !hops.isEmpty()) {
            completed++;
            ok.add("SMTP routing chain");
        } else {
            missed.add("SMTP routing chain (0 Received headers)");
        }

        // 3. MIME & Body decoding
        total++;
        boolean mimeTruncated = htmlFindings != null && htmlFindings.stream().anyMatch(f -> "MIME-LIMIT-EXCEEDED".equals(f.code()));
        if (!mimeTruncated) {
            completed++;
            ok.add("MIME/body structure");
        } else {
            missed.add("MIME truncated at safety bound");
        }

        // 4. Independent SPF evaluation
        total++;
        AuthState indSpf = AuthState.fromIndependentSpf(liveDns != null ? liveDns.spf() : null);
        if (indSpf != AuthState.UNAVAILABLE && indSpf != AuthState.NOT_EVALUATED && indSpf != AuthState.TEMPERROR) {
            completed++;
            ok.add("independent SPF (" + indSpf + ")");
        } else {
            missed.add("independent SPF (" + indSpf + ")");
        }

        // 5. Independent DKIM verification
        total++;
        if (dkimVerifications == null || dkimVerifications.isEmpty()) {
            completed++;
            ok.add("DKIM inspection (none signed)");
        } else {
            boolean allResolved = dkimVerifications.stream().noneMatch(d -> "VERIFICATION_INCOMPLETE".equals(d.status()));
            if (allResolved) {
                completed++;
                ok.add("cryptographic DKIM");
            } else {
                missed.add("cryptographic DKIM (DNS key unavailable)");
            }
        }

        // 6. Live DMARC policy & alignment
        if (from != null && from.present() && from.domain() != null) {
            total++;
            DmarcEvaluationResult dm = auth != null ? auth.dmarcEvaluation() : null;
            String pds = dm != null ? dm.policyDiscoveryStatus() : "UNAVAILABLE";
            if ("PUBLISHED".equals(pds) || "NOT_PUBLISHED".equals(pds) || "INVALID_POLICY".equals(pds)) {
                completed++;
                ok.add("live DMARC policy/alignment");
            } else {
                missed.add("live DMARC DNS (" + pds + ")");
            }

            // 7. RDAP domain registration freshness
            total++;
            boolean rdapDone = rdapChecks != null && rdapChecks.stream()
                    .anyMatch(r -> r.lookupStatus() != null && r.lookupStatus().isCompletedTelemetry());
            if (rdapDone) {
                completed++;
                ok.add("RDAP registry");
            } else {
                missed.add("RDAP registry");
            }
        }

        // 8. External Threat Intelligence (applicable when public IPs, links, or attachments exist)
        boolean hasPublicIps = hops != null && hops.stream()
                .flatMap(h -> h.enrichedIps().stream())
                .anyMatch(ip -> !ip.internal());
        boolean hasLinks = links != null && !links.isEmpty();
        boolean hasAtts = attachments != null && !attachments.isEmpty();
        if (hasPublicIps || hasLinks || hasAtts) {
            total++;
            boolean ipTiDone = !hasPublicIps || hops.stream()
                    .flatMap(h -> h.enrichedIps().stream())
                    .filter(ip -> !ip.internal())
                    .anyMatch(ip -> (ip.spamhaus() != null && ip.spamhaus().lookupStatus().isCompletedTelemetry())
                            || (ip.virusTotal() != null && ip.virusTotal().lookupStatus().isCompletedTelemetry())
                            || (ip.abuseIpDb() != null && ip.abuseIpDb().lookupStatus().isCompletedTelemetry()));
            boolean linkTiDone = !hasLinks || links.stream()
                    .anyMatch(l -> l.urlHaus() != null && l.urlHaus().lookupStatus().isCompletedTelemetry());
            boolean attTiDone = !hasAtts || attachments.stream()
                    .anyMatch(a -> (a.virusTotal() != null && a.virusTotal().lookupStatus().isCompletedTelemetry())
                            || (a.urlHaus() != null && a.urlHaus().lookupStatus().isCompletedTelemetry()));
            if (!airGapped && ipTiDone && linkTiDone && attTiDone) {
                completed++;
                ok.add("threat-intel feeds");
            } else {
                missed.add(airGapped ? "threat-intel (air-gapped)" : "threat-intel (unavailable/unconfigured/timeout)");
            }
        }

        int pct = total == 0 ? 100 : (int) Math.round(100.0 * completed / total);
        String level = airGapped ? "STATIC_ONLY"
                : (pct >= 85 ? "FULL" : (pct >= 65 ? "HIGH" : (pct >= 40 ? "PARTIAL" : "STATIC_ONLY")));
        String rationale = completed + "/" + total + " check domains completed ("
                + String.join(", ", ok)
                + (missed.isEmpty() ? ")" : "; incomplete: " + String.join(", ", missed) + ")");
        return new CoverageEval(level, pct, completed, total, rationale);
    }

    private ConfidenceEval evaluateConfidence(
            boolean airGapped,
            AuthResults auth,
            List<DkimVerificationResult> dkimVerifications,
            List<ReceivedHop> hops,
            LiveDnsReport liveDns,
            List<RdapDomainInfo> rdapChecks,
            List<ExtractedLink> links,
            List<AttachmentInfo> attachments,
            List<Finding> findings,
            List<EvidenceCorrelation> correlations,
            CoverageEval coverage
    ) {
        int score = 38;
        List<String> factors = new ArrayList<>();

        // Independent cryptographic DKIM carries strong local evidentiary weight
        AuthState indDkim = AuthState.fromIndependentDkimList(dkimVerifications);
        if (indDkim == AuthState.PASS || indDkim == AuthState.FAIL || indDkim == AuthState.INVALID) {
            score += 18;
            factors.add("independent cryptographic DKIM verified (" + indDkim + ")");
        } else if (indDkim == AuthState.UNAVAILABLE) {
            score -= 6;
            factors.add("DKIM public key unavailable");
        }

        // Independent RFC 7208 SPF
        AuthState indSpf = AuthState.fromIndependentSpf(liveDns != null ? liveDns.spf() : null);
        if (indSpf == AuthState.PASS || indSpf == AuthState.FAIL || indSpf == AuthState.SOFTFAIL || indSpf == AuthState.PERMERROR) {
            score += 14;
            factors.add("independent RFC 7208 SPF evaluated (" + indSpf + ")");
        } else if (indSpf == AuthState.TEMPERROR) {
            score -= 10;
            factors.add("SPF DNS lookup timed out / temperror");
        }

        // Live DMARC policy discovery
        DmarcEvaluationResult dmarcEval = auth != null ? auth.dmarcEvaluation() : null;
        if (dmarcEval != null && ("PUBLISHED".equals(dmarcEval.policyDiscoveryStatus()) || "NOT_PUBLISHED".equals(dmarcEval.policyDiscoveryStatus()))) {
            score += 10;
            factors.add("live DMARC DNS discovery completed");
        } else if (!airGapped && dmarcEval != null && "LOOKUP_FAILED".equals(dmarcEval.policyDiscoveryStatus())) {
            score -= 8;
            factors.add("DMARC DNS lookup failed");
        }

        if (!hops.isEmpty()) {
            score += 8;
            factors.add(hops.size() + " Received hop(s) reconstructed");
        } else {
            score -= 10;
            factors.add("no Received routing chain");
        }

        if (auth != null && (!auth.rawAuthenticationHeaders().isEmpty() || auth.spf().sourceHeader() != null)) {
            score += 7;
            factors.add("historical MTA auth header present");
        }

        if (airGapped) {
            score -= 12;
            factors.add("air-gapped static mode");
        } else {
            boolean rdapOk = rdapChecks != null && rdapChecks.stream()
                    .anyMatch(r -> r.lookupStatus() != null && r.lookupStatus().isCompletedTelemetry());
            if (rdapOk) {
                score += 6;
                factors.add("RDAP telemetry retrieved");
            }
            boolean anyTiTimeoutOrFail = (hops != null && hops.stream().flatMap(h -> h.enrichedIps().stream())
                    .filter(ip -> !ip.internal())
                    .anyMatch(ip -> (ip.spamhaus() != null && (ip.spamhaus().lookupStatus() == LookupStatus.TIMEOUT || ip.spamhaus().lookupStatus() == LookupStatus.LOOKUP_FAILED))
                            || (ip.virusTotal() != null && (ip.virusTotal().lookupStatus() == LookupStatus.TIMEOUT || ip.virusTotal().lookupStatus() == LookupStatus.LOOKUP_FAILED))
                            || (ip.abuseIpDb() != null && (ip.abuseIpDb().lookupStatus() == LookupStatus.TIMEOUT || ip.abuseIpDb().lookupStatus() == LookupStatus.LOOKUP_FAILED))))
                    || (links != null && links.stream().anyMatch(l -> l.urlHaus() != null
                            && (l.urlHaus().lookupStatus() == LookupStatus.TIMEOUT || l.urlHaus().lookupStatus() == LookupStatus.LOOKUP_FAILED)))
                    || (attachments != null && attachments.stream().anyMatch(a ->
                            (a.virusTotal() != null && (a.virusTotal().lookupStatus() == LookupStatus.TIMEOUT || a.virusTotal().lookupStatus() == LookupStatus.LOOKUP_FAILED))
                                    || (a.urlHaus() != null && (a.urlHaus().lookupStatus() == LookupStatus.TIMEOUT || a.urlHaus().lookupStatus() == LookupStatus.LOOKUP_FAILED))));
            if (anyTiTimeoutOrFail) {
                score -= 8;
                factors.add("external TI lookup timeout/error degraded confidence");
            }
        }

        if (!correlations.isEmpty()) {
            score += 12;
            factors.add(correlations.size() + " multi-category correlation cluster(s)");
        } else {
            long positiveFindings = findings.stream().filter(f -> f.baseWeight() > 0).count();
            if (positiveFindings >= 3) {
                score += 6;
            }
        }

        score = Math.max(15, Math.min(95, score));
        String level = score >= 75 ? "HIGH" : (score >= 50 ? "MEDIUM" : "LOW");
        return new ConfidenceEval(level, score, String.join("; ", factors) + " (Coverage: " + coverage.score() + "%).");
    }

    private String buildExecutiveSummary(
            int score,
            String riskLevel,
            ConfidenceEval conf,
            CoverageEval cov,
            String automatedVerdict,
            AddressInfo from,
            AddressInfo returnPath,
            AuthResults auth,
            List<DkimVerificationResult> dkimVerifications,
            LiveDnsReport liveDns,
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
        long positiveCount = findings.stream().filter(f -> f.baseWeight() > 0).count();
        String corrPart = correlations.isEmpty()
                ? (positiveCount == 0 ? "No positive threat indicators observed." : positiveCount + " isolated threat finding(s) require review.")
                : correlations.get(0).analystExplanation();

        AuthState indSpf = AuthState.fromIndependentSpf(liveDns != null ? liveDns.spf() : null);
        AuthState indDkim = AuthState.fromIndependentDkimList(dkimVerifications);
        AuthState indDmarc = AuthState.fromIndependentDmarc(auth.dmarcEvaluation());
        if (auth.layerSummary() != null && auth.layerSummary().independentVerification() != null) {
            indSpf = auth.layerSummary().independentVerification().spf();
            indDkim = auth.layerSummary().independentVerification().dkim();
            indDmarc = auth.layerSummary().independentVerification().dmarc();
        }

        return String.format(
                "AUTOMATED ASSESSMENT: %s (Risk %d/100 %s | Confidence: %s %d%% | Coverage: %s %d%%). " +
                        "Originated via %s claiming sender %s (Return-Path: %s); independent verification [SPF=%s, DKIM=%s, DMARC=%s], " +
                        "historical MTA header [SPF=%s, DKIM=%s, DMARC=%s].%s %s%s",
                automatedVerdict, score, riskLevel, conf.level(), conf.score(), cov.level(), cov.score(),
                origin, fromDom, rpDom,
                indSpf, indDkim, indDmarc,
                auth.spf().standardizedState(), auth.dkim().standardizedState(), auth.dmarc().standardizedState(),
                rdapPart, corrPart, airGapped ? " [AIR-GAPPED STATIC ONLY]" : ""
        );
    }

    private void checkPunycodeSender(Map<String, Finding> map, String field, AddressInfo info, HeaderEntry hdr, String analyzedAt) {
        if (info == null || !info.present() || info.domain() == null) return;
        if (DomainUtils.isPunycodeOrIdn(info.domain())) {
            String ascii = DomainUtils.toAsciiDomain(info.domain());
            String decoded = DomainUtils.decodePunycode(info.domain());
            String id = "IDN-PUNY-" + field.toUpperCase(Locale.ROOT);
            map.put(id, new Finding(
                    id, "IDENTITY", "HIGH",
                    "Punycode / IDN Homograph Domain in " + field,
                    field + " header uses an Internationalized Domain Name (" + ascii + " -> " + decoded + ") which may mimic a trusted brand.",
                    Map.of("header", field, "punycode", ascii, "unicode", decoded),
                    "HIGH", "RFC 5322 Headers", analyzedAt,
                    "Inspect Unicode characters carefully for Cyrillic/Greek homoglyphs.",
                    List.of(ascii),
                    List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "IDN homograph sender domain.")),
                    18, EmailHeaderUtils.lineRange(hdr)
            ));
        }
    }

    /**
     * Evaluates historical MTA-reported Authentication-Results using standardized {@link AuthState}.
     * Missing, unevaluated, neutral, or temperror states add ZERO risk points.
     * SOFTFAIL is kept distinct from FAIL/PERMERROR/INVALID.
     */
    private void addMtaAuthFinding(
            Map<String, Finding> map,
            String id,
            AuthProtocolStatus status,
            int failWeight,
            int softFailWeight,
            List<Integer> lines,
            String analyzedAt
    ) {
        if (status == null) return;
        AuthState st = status.standardizedState() != null
                ? status.standardizedState()
                : AuthState.fromMtaReportedToken(status.status(), status.sourceHeader() != null);

        if (st == AuthState.PASS || st == AuthState.NEUTRAL || st.isMissingOrUnavailable()) {
            return;
        }

        boolean isSoftFail = (st == AuthState.SOFTFAIL);
        String sev = isSoftFail ? "MEDIUM" : "HIGH";
        int weight = isSoftFail ? softFailWeight : failWeight;
        String title = status.protocol() + (isSoftFail
                ? " MTA-Reported SoftFail (" + st.name() + ")"
                : " MTA-Reported Authentication Failure (" + st.name() + ")");

        map.put(id, new Finding(
                id, "AUTHENTICATION", sev, title,
                "Receiving infrastructure header (" + (status.sourceHeader() != null ? status.sourceHeader() : "Authentication-Results")
                        + ") reported " + status.protocol() + "=" + status.status()
                        + " (historical MTA claim; distinct from EML.FORENSICS independent verification).",
                Map.of("protocol", status.protocol(),
                        "reportedStatus", status.status(),
                        "standardizedState", st.name(),
                        "provenance", "MTA_REPORTED_HEADER",
                        "rawSegment", status.details() != null ? status.details() : ""),
                isSoftFail ? "MEDIUM" : "HIGH",
                status.sourceHeader() != null ? status.sourceHeader() : "Authentication-Results",
                analyzedAt,
                "Correlate historical MTA header claim against independent cryptographic DKIM and current DNS policy.",
                List.of(),
                List.of(mitre("T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion", "Failed " + status.protocol() + " check.")),
                weight, lines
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
