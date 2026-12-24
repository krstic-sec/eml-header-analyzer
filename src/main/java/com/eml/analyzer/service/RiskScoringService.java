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
import com.eml.analyzer.model.CoverageCheckItem;
import com.eml.analyzer.model.CoverageCheckState;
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
import com.eml.analyzer.model.ProviderDisagreement;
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
import java.util.Comparator;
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
                multipartSimilarity, htmlFindings, fakeReplyThread, airGapped, analyzedAt,
                PhishingContentSignals.empty(), List.of(),
                inferHasHtmlBody(PhishingContentSignals.empty(), htmlFindings, trackingPixels, multipartMismatch));
    }

    /**
     * Full evaluation including content-level phishing detectors ({@code CNT-BRAND-IMPERSONATION},
     * {@code CNT-BILLING-LURE}). {@code ATT-MOBILECONFIG} only needs attachment metadata and is evaluated in all overloads.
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
        return evaluate(headers, from, returnPath, replyTo, domainWarnings, auth, dkimVerifications, arcValidation,
                liveDns, rdapChecks, hops, links, trackingPixels, qrFindings, attachments, multipartMismatch,
                multipartSimilarity, htmlFindings, fakeReplyThread, airGapped, analyzedAt,
                contentSignals, List.of(),
                inferHasHtmlBody(contentSignals, htmlFindings, trackingPixels, multipartMismatch));
    }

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
            PhishingContentSignals contentSignals,
            List<ProviderDisagreement> intelDisagreements,
            boolean hasHtmlBody
    ) {
        PhishingContentSignals signals = contentSignals != null ? contentSignals : PhishingContentSignals.empty();
        List<ProviderDisagreement> disagreements = intelDisagreements != null ? intelDisagreements : List.of();
        boolean effectiveHasHtml = hasHtmlBody || inferHasHtmlBody(signals, htmlFindings, trackingPixels, multipartMismatch);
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

        List<Finding> rawFindings = new ArrayList<>(deduplicatedFindings.values());
        List<Finding> dedupedFindings = applyNonDestructiveDeduplication(rawFindings);
        List<EvidenceCorrelation> correlations = correlationService.correlate(dedupedFindings);
        List<Finding> findings = crossLinkCorrelationsAndDuplicates(dedupedFindings, correlations);

        // --- EXPLAINABLE, CORRELATION-AWARE 6-CATEGORY SCORING ---
        Map<String, Integer> initialCategoryScores = initSixCategories();
        Map<String, Integer> finalCategoryScores = initSixCategories();

        for (Finding f : findings) {
            if (f.baseWeight() > 0) {
                String catLabel = toDisplayCategory(f.category());
                initialCategoryScores.put(catLabel, Math.min(100, initialCategoryScores.getOrDefault(catLabel, 0) + f.baseWeight()));
            }
        }

        // Rank active (non-suppressed, positive-weight) findings within each category by baseWeight descending
        // so diminishing returns (1.0, 0.65, 0.40) are strictly monotonic regardless of rule evaluation order.
        Map<String, List<Finding>> activeByCategory = new LinkedHashMap<>();
        for (Finding f : findings) {
            if (f.baseWeight() > 0 && !f.duplicateSuppressed()) {
                activeByCategory.computeIfAbsent(toDisplayCategory(f.category()), k -> new ArrayList<>()).add(f);
            }
        }
        Map<String, Integer> activeRankById = new LinkedHashMap<>();
        for (List<Finding> catList : activeByCategory.values()) {
            catList.sort(Comparator.comparingInt(Finding::baseWeight).reversed());
            for (int idx = 0; idx < catList.size(); idx++) {
                activeRankById.put(catList.get(idx).id(), idx);
            }
        }

        List<ScoreContribution> breakdown = new ArrayList<>();
        int totalApplied = 0;
        int suppressedDuplicateCount = 0;

        for (Finding f : findings) {
            String catLabel = toDisplayCategory(f.category());
            if (f.baseWeight() <= 0) {
                breakdown.add(new ScoreContribution(
                        f.id(), catLabel, f.severity(), f.title(), 0, 0, 0.0, false, null, f.relatedFindingIds(),
                        "Informational / telemetry availability notice (0 risk points — missing or unavailable checks affect Coverage & Confidence, never Risk)"
                ));
                continue;
            }
            if (f.duplicateSuppressed()) {
                suppressedDuplicateCount++;
                breakdown.add(new ScoreContribution(
                        f.id(), catLabel, f.severity(), f.title(), f.baseWeight(), 0, 0.0,
                        true, f.duplicateOfFindingId(), f.relatedFindingIds(),
                        "Duplicate suppressed (0 risk points — primary indicator scored in "
                                + f.duplicateOfFindingId() + ": " + f.deduplicationReason() + ")"
                ));
                continue;
            }

            int rank = activeRankById.getOrDefault(f.id(), 0);
            double factor = rank == 0 ? 1.0 : (rank == 1 ? 0.65 : 0.40);
            int applied = Math.max(1, (int) Math.round(f.baseWeight() * factor));
            String note = rank == 0
                    ? "Primary signal in " + catLabel + " (100% weight)"
                    : String.format(Locale.US, "Secondary signal #%d in %s (%.0f%% diminishing weight to prevent within-category inflation)", rank + 1, catLabel, factor * 100);

            finalCategoryScores.put(catLabel, Math.min(100, finalCategoryScores.getOrDefault(catLabel, 0) + applied));
            totalApplied += applied;
            breakdown.add(new ScoreContribution(
                    f.id(), catLabel, f.severity(), f.title(), f.baseWeight(), applied,
                    factor, false, null, f.relatedFindingIds(), note
            ));
        }

        // Anti-double-counting correlation bonus:
        // +6 when >=1 multi-category correlation exists across >=2 categories;
        // +12 max ONLY when >=2 correlations span >=3 distinct forensic categories.
        Set<String> allCorrelatedCategories = new LinkedHashSet<>();
        long multiCategoryCorrelations = 0;
        for (EvidenceCorrelation c : correlations) {
            if (c.categoriesInvolved() != null && c.categoriesInvolved().size() >= 2) {
                multiCategoryCorrelations++;
                allCorrelatedCategories.addAll(c.categoriesInvolved());
            }
        }
        int corrBonus = multiCategoryCorrelations == 0 ? 0
                : ((multiCategoryCorrelations >= 2 && allCorrelatedCategories.size() >= 3) ? 12 : 6);
        if (corrBonus > 0) {
            totalApplied += corrBonus;
            breakdown.add(new ScoreContribution(
                    "CORR-BONUS", "Correlation", "HIGH",
                    "Multi-category corroboration (" + multiCategoryCorrelations + " multi-domain pattern(s) across "
                            + allCorrelatedCategories.size() + " categories)",
                    corrBonus, corrBonus, 1.0, false, null, List.of(),
                    "Independent signals across " + allCorrelatedCategories.size()
                            + " distinct forensic categories corroborate risk without double-counting overlapping patterns."
            ));
        }

        int finalScore = Math.min(100, Math.max(0, totalApplied));
        String riskLevel = finalScore >= 75 ? "CRITICAL" : (finalScore >= 50 ? "HIGH" : (finalScore >= 25 ? "MEDIUM" : "LOW"));

        List<String> primaryScoreDrivers = buildPrimaryScoreDrivers(breakdown, finalScore);

        // --- SEPARATE COVERAGE & CONFIDENCE ASSESSMENTS ---
        CoverageEval cov = evaluateCoverage(
                headers, from, hops, dkimVerifications, auth, liveDns, rdapChecks,
                links, qrFindings, attachments, htmlFindings, effectiveHasHtml, airGapped
        );
        ConfidenceEval conf = evaluateConfidence(
                airGapped, finalScore, auth, dkimVerifications, hops, liveDns, rdapChecks,
                links, attachments, findings, correlations, disagreements, cov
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

        List<String> improvementHints = buildAssessmentImprovementHints(
                airGapped, authVerificationUnavailable, hops, attachments, cov.checks(), disagreements
        );

        String executiveSummary = buildExecutiveSummary(
                finalScore, riskLevel, conf, cov, automatedVerdict, from, returnPath, auth, dkimVerifications, liveDns, rdapChecks, hops, findings, correlations, airGapped
        );

        RiskAssessment assessment = new RiskAssessment(
                finalScore,
                riskLevel,
                conf.level(),
                conf.score(),
                conf.rationale(),
                automatedVerdict,
                executiveSummary,
                initialCategoryScores,
                finalCategoryScores,
                breakdown,
                corrBonus,
                suppressedDuplicateCount,
                RiskAssessment.defaultVerdictThresholds(),
                primaryScoreDrivers,
                cov.level(),
                cov.score(),
                cov.completed(),
                cov.total(),
                cov.rationale(),
                cov.checks(),
                cov.incompleteSummaries(),
                improvementHints,
                RiskAssessment.defaultMetricDefinitions()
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

    private record CoverageEval(
            String level,
            int score,
            int completed,
            int total,
            String rationale,
            List<CoverageCheckItem> checks,
            List<String> incompleteSummaries
    ) {}
    private record ConfidenceEval(String level, int score, String rationale) {}

    private static boolean inferHasHtmlBody(
            PhishingContentSignals signals,
            List<HtmlObfuscationFinding> htmlFindings,
            List<TrackingPixel> trackingPixels,
            boolean multipartMismatch
    ) {
        return (signals != null && signals.htmlVisibleText() != null && !signals.htmlVisibleText().isBlank())
                || (htmlFindings != null && htmlFindings.stream().anyMatch(f -> f.code() != null && f.code().startsWith("HTML-")))
                || (trackingPixels != null && !trackingPixels.isEmpty())
                || multipartMismatch;
    }

    private static Map<String, Integer> initSixCategories() {
        Map<String, Integer> map = new LinkedHashMap<>();
        map.put("Identity", 0);
        map.put("Authentication", 0);
        map.put("Infrastructure", 0);
        map.put("Content", 0);
        map.put("Links", 0);
        map.put("Attachments", 0);
        return map;
    }

    private static String normalizeDomainOrHostKey(String host) {
        if (host == null || host.isBlank() || "null".equalsIgnoreCase(host)) return "";
        String trimmed = host.trim().toLowerCase(Locale.ROOT);
        String reg = DomainUtils.extractRegistrableDomain(trimmed);
        return reg != null ? reg.toLowerCase(Locale.ROOT) : trimmed;
    }

    private List<Finding> applyNonDestructiveDeduplication(List<Finding> rawFindings) {
        Map<String, String> primaryByIndicatorKey = new LinkedHashMap<>();
        List<Finding> out = new ArrayList<>(rawFindings.size());

        for (Finding f : rawFindings) {
            if (f.baseWeight() <= 0) {
                out.add(f);
                continue;
            }
            String id = f.id();
            if (id.startsWith("LNK-DECEPTIVE-")) {
                String domKey = normalizeDomainOrHostKey(f.evidence().get("targetHost"));
                if (!domKey.isEmpty()) {
                    String key = "deceptiveDomain:" + domKey;
                    String existing = primaryByIndicatorKey.get(key);
                    if (existing != null) {
                        out.add(f.asDuplicateSuppressed(existing,
                                "Repeated deceptive hyperlink targeting already-scored destination domain '" + domKey + "'"));
                        continue;
                    }
                    primaryByIndicatorKey.put(key, id);
                    primaryByIndicatorKey.putIfAbsent("obfLinkDomain:" + domKey, id);
                }
            } else if (id.startsWith("LNK-CREDENTIAL-")) {
                String domKey = normalizeDomainOrHostKey(f.evidence().get("targetHost"));
                if (!domKey.isEmpty()) {
                    String key = "obfLinkDomain:" + domKey;
                    String existing = primaryByIndicatorKey.get(key);
                    if (existing != null) {
                        out.add(f.asDuplicateSuppressed(existing,
                                "Embedded-credential hyperlink targets destination domain '" + domKey + "' already scored in " + existing));
                        continue;
                    }
                    primaryByIndicatorKey.put(key, id);
                }
            } else if (id.startsWith("IDN-PUNY-") || id.startsWith("LNK-PUNY-")) {
                String puny = f.evidence().get("punycode");
                String domKey = normalizeDomainOrHostKey(puny);
                if (!domKey.isEmpty()) {
                    String key = "punycodeDomain:" + domKey;
                    String existing = primaryByIndicatorKey.get(key);
                    if (existing != null) {
                        out.add(f.asDuplicateSuppressed(existing,
                                "Same Punycode/IDN registrable domain '" + domKey + "' already scored in " + existing));
                        continue;
                    }
                    primaryByIndicatorKey.put(key, id);
                }
            } else if (id.startsWith("LNK-QUISH-")) {
                String payload = f.evidence().get("payload");
                if (payload != null && !payload.isBlank()) {
                    String key = "qrPayload:" + payload.trim().toLowerCase(Locale.ROOT);
                    String existing = primaryByIndicatorKey.get(key);
                    if (existing != null) {
                        out.add(f.asDuplicateSuppressed(existing,
                                "Identical QR code payload decoded from multiple embedded images"));
                        continue;
                    }
                    primaryByIndicatorKey.put(key, id);
                }
            } else if (id.startsWith("ATT-") && !id.equals("ATT-MOBILECONFIG") && !id.startsWith("ATT-DUPNAME-")) {
                String sha = f.evidence().get("sha256");
                int lastDash = id.lastIndexOf('-');
                String family = lastDash > 3 ? id.substring(0, lastDash) : id;
                if (sha != null && !sha.isBlank()) {
                    String key = "attSha:" + family + ":" + sha.trim().toLowerCase(Locale.ROOT);
                    String existing = primaryByIndicatorKey.get(key);
                    if (existing != null) {
                        out.add(f.asDuplicateSuppressed(existing,
                                "Identical attachment SHA-256 (" + sha + ") already scored under " + existing + " across MIME parts"));
                        continue;
                    }
                    primaryByIndicatorKey.put(key, id);
                }
            }
            out.add(f);
        }
        return out;
    }

    private List<Finding> crossLinkCorrelationsAndDuplicates(List<Finding> findings, List<EvidenceCorrelation> correlations) {
        Map<String, Set<String>> relatedById = new LinkedHashMap<>();
        Map<String, Set<String>> corrById = new LinkedHashMap<>();

        for (EvidenceCorrelation c : correlations) {
            for (String fid : c.findingIds()) {
                corrById.computeIfAbsent(fid, k -> new LinkedHashSet<>()).add(c.correlationId());
                for (String other : c.findingIds()) {
                    if (!other.equals(fid)) {
                        relatedById.computeIfAbsent(fid, k -> new LinkedHashSet<>()).add(other);
                    }
                }
            }
        }
        for (Finding f : findings) {
            if (f.duplicateSuppressed() && f.duplicateOfFindingId() != null) {
                relatedById.computeIfAbsent(f.id(), k -> new LinkedHashSet<>()).add(f.duplicateOfFindingId());
                relatedById.computeIfAbsent(f.duplicateOfFindingId(), k -> new LinkedHashSet<>()).add(f.id());
            }
        }

        List<Finding> linked = new ArrayList<>(findings.size());
        for (Finding f : findings) {
            List<String> rel = new ArrayList<>(relatedById.getOrDefault(f.id(), Set.of()));
            List<String> cids = new ArrayList<>(corrById.getOrDefault(f.id(), Set.of()));
            linked.add((rel.isEmpty() && cids.isEmpty()) ? f : f.withCorrelations(rel, cids));
        }
        return linked;
    }

    private static List<String> buildPrimaryScoreDrivers(List<ScoreContribution> breakdown, int finalScore) {
        if (finalScore <= 0) {
            return List.of("No suspicious or malicious threat indicators observed (0 risk points).");
        }
        return breakdown.stream()
                .filter(sc -> sc.appliedWeight() > 0)
                .sorted(Comparator.comparingInt(ScoreContribution::appliedWeight).reversed())
                .limit(5)
                .map(sc -> sc.findingId() + " (+" + sc.appliedWeight() + " pts, " + sc.category() + "): " + sc.title())
                .toList();
    }

    private static List<String> buildAssessmentImprovementHints(
            boolean airGapped,
            boolean authVerificationUnavailable,
            List<ReceivedHop> hops,
            List<AttachmentInfo> attachments,
            List<CoverageCheckItem> checks,
            List<ProviderDisagreement> disagreements
    ) {
        Set<String> hints = new LinkedHashSet<>();
        if (airGapped) {
            hints.add("Re-run analysis in connected mode (or supply offline DNS/TI telemetry) to verify SPF, cryptographic DKIM public keys, DMARC policy, RDAP domain age, and IOC reputation.");
        }
        if (!airGapped && authVerificationUnavailable) {
            hints.add("Obtain live DNS TXT records for sender SPF, DKIM selector public keys, and _dmarc policy to independently verify sender authorization.");
        }
        if (hops == null || hops.isEmpty()) {
            hints.add("Acquire full perimeter MTA headers including SMTP Received lines to reconstruct relay hops and originating client IP.");
        }
        for (CoverageCheckItem item : checks) {
            if ("THREAT_INTELLIGENCE_LOOKUPS".equals(item.areaId())) {
                if (item.state() == CoverageCheckState.UNAVAILABLE && item.detail().contains("API key")) {
                    hints.add("Configure VirusTotal and/or AbuseIPDB API keys in local settings to enable commercial IP and file-hash reputation checks.");
                } else if (item.state() == CoverageCheckState.FAILED || item.state() == CoverageCheckState.UNAVAILABLE) {
                    hints.add("Retry external threat-intelligence lookups when network/provider connectivity stabilizes to replace unavailable or stale telemetry.");
                }
            }
            if ("ARCHIVE_INSPECTION".equals(item.areaId()) && item.state() == CoverageCheckState.UNAVAILABLE) {
                hints.add("Submit password-protected archive attachment to an isolated malware sandbox to inspect encrypted inner payloads.");
            }
        }
        if (attachments != null && attachments.stream().anyMatch(AttachmentInfo::suspicious)) {
            hints.add("Detonate high-risk or unrecognized attachments in an isolated sandbox and verify SHA-256 hashes against endpoint EDR telemetry.");
        }
        if (disagreements != null && !disagreements.isEmpty()) {
            hints.add("Resolve conflicting threat-intelligence provider verdicts by cross-checking perimeter mail logs, passive DNS, and web proxy telemetry.");
        }
        if (hints.isEmpty()) {
            hints.add("All applicable static, cryptographic, DNS, and threat-intelligence checks completed; correlate with mail gateway delivery logs or endpoint telemetry if user interaction occurred.");
        }
        return new ArrayList<>(hints);
    }

    private CoverageEval evaluateCoverage(
            List<HeaderEntry> headers,
            AddressInfo from,
            List<ReceivedHop> hops,
            List<DkimVerificationResult> dkimVerifications,
            AuthResults auth,
            LiveDnsReport liveDns,
            List<RdapDomainInfo> rdapChecks,
            List<ExtractedLink> links,
            List<QrCodeFinding> qrFindings,
            List<AttachmentInfo> attachments,
            List<HtmlObfuscationFinding> htmlFindings,
            boolean hasHtmlBody,
            boolean airGapped
    ) {
        List<CoverageCheckItem> checks = new ArrayList<>(11);
        boolean mimeTruncated = htmlFindings != null && htmlFindings.stream().anyMatch(f -> "MIME-LIMIT-EXCEEDED".equals(f.code()));
        boolean hasFromDomain = from != null && from.present() && from.domain() != null && !from.domain().isBlank();
        boolean hasLinks = links != null && !links.isEmpty();
        boolean hasAtts = attachments != null && !attachments.isEmpty();
        boolean hasArchives = hasAtts && attachments.stream().anyMatch(RiskScoringService::isArchiveAttachment);
        boolean hasPublicIps = hops != null && hops.stream()
                .flatMap(h -> h.enrichedIps().stream())
                .anyMatch(ip -> ip != null && !ip.internal());

        // 1. HEADER_PARSING (weight 10)
        if (headers != null && !headers.isEmpty()) {
            checks.add(new CoverageCheckItem("HEADER_PARSING", "Header Parsing",
                    CoverageCheckState.COMPLETED, 10, headers.size() + " RFC 5322 header field(s) parsed"));
        } else {
            checks.add(new CoverageCheckItem("HEADER_PARSING", "Header Parsing",
                    CoverageCheckState.FAILED, 10, "No RFC 5322 header fields parsed"));
        }

        // 2. AUTHENTICATION_ANALYSIS (weight 16)
        AuthState indSpf = AuthState.fromIndependentSpf(liveDns != null ? liveDns.spf() : null);
        boolean dkimIncomplete = dkimVerifications != null && dkimVerifications.stream()
                .anyMatch(d -> "VERIFICATION_INCOMPLETE".equals(d.status()));
        DmarcEvaluationResult dm = auth != null ? auth.dmarcEvaluation() : null;
        String pds = dm != null ? dm.policyDiscoveryStatus() : "UNAVAILABLE";
        boolean dmarcResolved = !hasFromDomain || "PUBLISHED".equals(pds) || "NOT_PUBLISHED".equals(pds) || "INVALID_POLICY".equals(pds);
        if (airGapped) {
            checks.add(new CoverageCheckItem("AUTHENTICATION_ANALYSIS", "Authentication Analysis",
                    CoverageCheckState.SKIPPED, 16, "Air-gapped mode active; live SPF/DKIM/DMARC verification skipped"));
        } else if (indSpf == AuthState.TEMPERROR || dkimIncomplete || "LOOKUP_FAILED".equals(pds)) {
            checks.add(new CoverageCheckItem("AUTHENTICATION_ANALYSIS", "Authentication Analysis",
                    CoverageCheckState.FAILED, 16,
                    "DNS lookup failure/timeout during independent auth (SPF=" + indSpf + ", DMARC=" + pds + ")"));
        } else if (!dmarcResolved || indSpf == AuthState.UNAVAILABLE || (hops != null && !hops.isEmpty() && hasPublicIps && indSpf == AuthState.NOT_EVALUATED)) {
            checks.add(new CoverageCheckItem("AUTHENTICATION_ANALYSIS", "Authentication Analysis",
                    CoverageCheckState.UNAVAILABLE, 16, "Live authentication DNS verifier unavailable"));
        } else {
            checks.add(new CoverageCheckItem("AUTHENTICATION_ANALYSIS", "Authentication Analysis",
                    CoverageCheckState.COMPLETED, 16,
                    "Independent SPF (" + indSpf + "), cryptographic DKIM, and DMARC alignment evaluated"));
        }

        // 3. DNS_ANALYSIS (weight 16)
        if (!hasFromDomain) {
            checks.add(new CoverageCheckItem("DNS_ANALYSIS", "DNS Analysis",
                    CoverageCheckState.NOT_APPLICABLE, 16, "No sender domain present in From header"));
        } else if (airGapped) {
            checks.add(new CoverageCheckItem("DNS_ANALYSIS", "DNS Analysis",
                    CoverageCheckState.SKIPPED, 16, "Air-gapped mode active; live DNS queries skipped"));
        } else if (liveDns == null || (liveDns.spf() != null && "DISABLED".equals(liveDns.spf().evaluationResult()))) {
            checks.add(new CoverageCheckItem("DNS_ANALYSIS", "DNS Analysis",
                    CoverageCheckState.UNAVAILABLE, 16, "Live DNS forensics disabled/unavailable"));
        } else if (indSpf == AuthState.TEMPERROR || "LOOKUP_FAILED".equals(pds)
                || (liveDns.dkimKeys() != null && liveDns.dkimKeys().stream().anyMatch(k -> k.lookupFailed()))) {
            checks.add(new CoverageCheckItem("DNS_ANALYSIS", "DNS Analysis",
                    CoverageCheckState.FAILED, 16, "One or more DNS TXT/MX lookups failed or timed out"));
        } else {
            checks.add(new CoverageCheckItem("DNS_ANALYSIS", "DNS Analysis",
                    CoverageCheckState.COMPLETED, 16, "Live SPF, DMARC, DKIM selector, and MX DNS records queried"));
        }

        // 4. ROUTING_ANALYSIS (weight 10)
        if (hops != null && !hops.isEmpty()) {
            checks.add(new CoverageCheckItem("ROUTING_ANALYSIS", "Routing Analysis",
                    CoverageCheckState.COMPLETED, 10, hops.size() + " SMTP Received hop(s) reconstructed"));
        } else {
            checks.add(new CoverageCheckItem("ROUTING_ANALYSIS", "Routing Analysis",
                    CoverageCheckState.UNAVAILABLE, 10, "0 SMTP Received headers present in message"));
        }

        // 5. CONTENT_INSPECTION (weight 8)
        if (mimeTruncated) {
            checks.add(new CoverageCheckItem("CONTENT_INSPECTION", "Content Inspection",
                    CoverageCheckState.FAILED, 8, "MIME traversal truncated at safety bound"));
        } else {
            checks.add(new CoverageCheckItem("CONTENT_INSPECTION", "Content Inspection",
                    CoverageCheckState.COMPLETED, 8, "MIME structure, plain-text content, and lure patterns inspected"));
        }

        // 6. HTML_INSPECTION (weight 6)
        if (!hasHtmlBody) {
            checks.add(new CoverageCheckItem("HTML_INSPECTION", "HTML Inspection",
                    CoverageCheckState.NOT_APPLICABLE, 6, "Message does not contain a text/html MIME part"));
        } else if (mimeTruncated) {
            checks.add(new CoverageCheckItem("HTML_INSPECTION", "HTML Inspection",
                    CoverageCheckState.FAILED, 6, "HTML inspection incomplete due to MIME safety truncation"));
        } else {
            checks.add(new CoverageCheckItem("HTML_INSPECTION", "HTML Inspection",
                    CoverageCheckState.COMPLETED, 6, "HTML DOM obfuscation, forms, scripts, and tracking beacons inspected"));
        }

        // 7. URL_EXTRACTION (weight 6)
        if (mimeTruncated) {
            checks.add(new CoverageCheckItem("URL_EXTRACTION", "URL Extraction",
                    CoverageCheckState.FAILED, 6, "URL extraction incomplete due to MIME safety truncation"));
        } else {
            int linkCnt = links != null ? links.size() : 0;
            int qrCnt = qrFindings != null ? qrFindings.size() : 0;
            checks.add(new CoverageCheckItem("URL_EXTRACTION", "URL Extraction",
                    CoverageCheckState.COMPLETED, 6, linkCnt + " URL(s) and " + qrCnt + " QR payload(s) extracted/inspected"));
        }

        // 8. URL_REPUTATION_CHECKS (weight 10)
        if (!hasLinks) {
            checks.add(new CoverageCheckItem("URL_REPUTATION_CHECKS", "URL Reputation Checks",
                    CoverageCheckState.NOT_APPLICABLE, 10, "Message contains no hyperlinks to query"));
        } else if (airGapped) {
            checks.add(new CoverageCheckItem("URL_REPUTATION_CHECKS", "URL Reputation Checks",
                    CoverageCheckState.SKIPPED, 10, "Air-gapped mode active; URLhaus lookups skipped"));
        } else {
            boolean anyTimeoutOrErr = links.stream().anyMatch(l -> l.urlHaus() != null
                    && (l.urlHaus().lookupStatus() == LookupStatus.TIMEOUT || l.urlHaus().lookupStatus() == LookupStatus.LOOKUP_FAILED));
            boolean anyDisabledOrRateOrStale = links.stream().anyMatch(l -> l.urlHaus() == null
                    || l.urlHaus().lookupStatus() == LookupStatus.DISABLED
                    || l.urlHaus().lookupStatus() == LookupStatus.RATE_LIMITED
                    || l.urlHaus().lookupStatus() == LookupStatus.STALE);
            if (anyTimeoutOrErr) {
                checks.add(new CoverageCheckItem("URL_REPUTATION_CHECKS", "URL Reputation Checks",
                        CoverageCheckState.FAILED, 10, "URLhaus lookup timed out or returned transport error"));
            } else if (anyDisabledOrRateOrStale) {
                checks.add(new CoverageCheckItem("URL_REPUTATION_CHECKS", "URL Reputation Checks",
                        CoverageCheckState.UNAVAILABLE, 10, "URL reputation feed disabled, rate-limited, or stale"));
            } else {
                checks.add(new CoverageCheckItem("URL_REPUTATION_CHECKS", "URL Reputation Checks",
                        CoverageCheckState.COMPLETED, 10, "URL reputation queried for " + links.size() + " extracted link(s)"));
            }
        }

        // 9. ATTACHMENT_INSPECTION (weight 8)
        if (!hasAtts) {
            checks.add(new CoverageCheckItem("ATTACHMENT_INSPECTION", "Attachment Inspection",
                    CoverageCheckState.NOT_APPLICABLE, 8, "Message contains no attachments (excluded from denominator)"));
        } else if (mimeTruncated) {
            checks.add(new CoverageCheckItem("ATTACHMENT_INSPECTION", "Attachment Inspection",
                    CoverageCheckState.FAILED, 8, "Attachment extraction truncated at safety limit"));
        } else {
            checks.add(new CoverageCheckItem("ATTACHMENT_INSPECTION", "Attachment Inspection",
                    CoverageCheckState.COMPLETED, 8,
                    attachments.size() + " attachment(s) hashed and inspected for magic-byte/extension anomalies"));
        }

        // 10. ARCHIVE_INSPECTION (weight 6)
        if (!hasArchives) {
            checks.add(new CoverageCheckItem("ARCHIVE_INSPECTION", "Archive Inspection",
                    CoverageCheckState.NOT_APPLICABLE, 6, "No archive attachments (.zip/.gz/.tar) present"));
        } else if (attachments.stream().anyMatch(AttachmentInfo::zipBombDetected)) {
            checks.add(new CoverageCheckItem("ARCHIVE_INSPECTION", "Archive Inspection",
                    CoverageCheckState.FAILED, 6, "Archive safety limit triggered; inner traversal halted safely"));
        } else if (attachments.stream().anyMatch(AttachmentInfo::encryptedZip)) {
            checks.add(new CoverageCheckItem("ARCHIVE_INSPECTION", "Archive Inspection",
                    CoverageCheckState.UNAVAILABLE, 6, "Encrypted ZIP prevents static inspection of inner entries"));
        } else {
            checks.add(new CoverageCheckItem("ARCHIVE_INSPECTION", "Archive Inspection",
                    CoverageCheckState.COMPLETED, 6, "Archive entries inspected within bounded safety limits"));
        }

        // 11. THREAT_INTELLIGENCE_LOOKUPS (weight 16)
        boolean hasRegistrableDomain = from != null && from.present() && from.registrableDomain() != null;
        if (!hasPublicIps && !hasAtts && !hasRegistrableDomain) {
            checks.add(new CoverageCheckItem("THREAT_INTELLIGENCE_LOOKUPS", "Threat-Intelligence Lookups",
                    CoverageCheckState.NOT_APPLICABLE, 16, "No public IPs, registrable domains, or attachment hashes present"));
        } else if (airGapped) {
            checks.add(new CoverageCheckItem("THREAT_INTELLIGENCE_LOOKUPS", "Threat-Intelligence Lookups",
                    CoverageCheckState.SKIPPED, 16, "Air-gapped mode active; RDAP, DNSBL, VirusTotal, and AbuseIPDB skipped"));
        } else {
            EvalTiCoverage tiCov = classifyThreatIntelCoverage(
                    hasRegistrableDomain, rdapChecks, hasPublicIps, hops, hasAtts, attachments
            );
            checks.add(new CoverageCheckItem("THREAT_INTELLIGENCE_LOOKUPS", "Threat-Intelligence Lookups",
                    tiCov.state(), 16, tiCov.detail()));
        }

        int totalApplicableChecks = 0;
        int completedChecks = 0;
        int totalWeight = 0;
        int completedWeight = 0;
        List<String> okNames = new ArrayList<>();
        List<String> incompleteSummaries = new ArrayList<>();

        for (CoverageCheckItem item : checks) {
            if (item.state() == CoverageCheckState.NOT_APPLICABLE) {
                continue;
            }
            totalApplicableChecks++;
            totalWeight += item.weight();
            if (item.state() == CoverageCheckState.COMPLETED) {
                completedChecks++;
                completedWeight += item.weight();
                okNames.add(item.areaName());
            } else {
                incompleteSummaries.add(item.areaId() + " [" + item.state().name() + "]: " + item.detail());
            }
        }

        int pct = totalWeight == 0 ? 100 : (int) Math.round(100.0 * completedWeight / totalWeight);
        String level = airGapped ? "STATIC_ONLY"
                : (pct >= 85 ? "FULL" : (pct >= 65 ? "HIGH" : (pct >= 40 ? "PARTIAL" : "STATIC_ONLY")));
        String rationale = completedChecks + "/" + totalApplicableChecks + " applicable areas completed ("
                + pct + "% weighted: " + String.join(", ", okNames)
                + (incompleteSummaries.isEmpty() ? ")" : "; incomplete: " + String.join("; ", incompleteSummaries) + ")");
        return new CoverageEval(level, pct, completedChecks, totalApplicableChecks, rationale, checks, incompleteSummaries);
    }

    private record EvalTiCoverage(CoverageCheckState state, String detail) {}

    private static EvalTiCoverage classifyThreatIntelCoverage(
            boolean hasRegistrableDomain,
            List<RdapDomainInfo> rdapChecks,
            boolean hasPublicIps,
            List<ReceivedHop> hops,
            boolean hasAtts,
            List<AttachmentInfo> attachments
    ) {
        boolean anyTimeoutOrFailed = false;
        boolean anyMissingApiKey = false;
        boolean anyDisabledOrRateOrStale = false;

        if (hasRegistrableDomain) {
            if (rdapChecks == null || rdapChecks.isEmpty()) {
                anyDisabledOrRateOrStale = true;
            } else {
                for (RdapDomainInfo r : rdapChecks) {
                    LookupStatus st = r.lookupStatus();
                    if (st == LookupStatus.TIMEOUT || st == LookupStatus.LOOKUP_FAILED) anyTimeoutOrFailed = true;
                    else if (st == LookupStatus.DISABLED || st == LookupStatus.RATE_LIMITED || st == LookupStatus.STALE) anyDisabledOrRateOrStale = true;
                }
            }
        }

        if (hasPublicIps && hops != null) {
            for (ReceivedHop h : hops) {
                for (IpEnrichment ip : h.enrichedIps()) {
                    if (ip == null || ip.internal()) continue;
                    LookupStatus sh = ip.spamhaus() != null ? ip.spamhaus().lookupStatus() : LookupStatus.DISABLED;
                    LookupStatus vt = ip.virusTotal() != null ? ip.virusTotal().lookupStatus() : LookupStatus.DISABLED;
                    LookupStatus ab = ip.abuseIpDb() != null ? ip.abuseIpDb().lookupStatus() : LookupStatus.DISABLED;

                    if (sh == LookupStatus.TIMEOUT || sh == LookupStatus.LOOKUP_FAILED
                            || vt == LookupStatus.TIMEOUT || vt == LookupStatus.LOOKUP_FAILED
                            || ab == LookupStatus.TIMEOUT || ab == LookupStatus.LOOKUP_FAILED) {
                        anyTimeoutOrFailed = true;
                    }
                    if ((ip.virusTotal() != null && !ip.virusTotal().enabled())
                            || (ip.abuseIpDb() != null && !ip.abuseIpDb().enabled())) {
                        anyMissingApiKey = true;
                    }
                    if (sh == LookupStatus.DISABLED || sh == LookupStatus.RATE_LIMITED || sh == LookupStatus.STALE
                            || vt == LookupStatus.DISABLED || vt == LookupStatus.RATE_LIMITED || vt == LookupStatus.STALE
                            || ab == LookupStatus.DISABLED || ab == LookupStatus.RATE_LIMITED || ab == LookupStatus.STALE) {
                        anyDisabledOrRateOrStale = true;
                    }
                }
            }
        }

        if (hasAtts && attachments != null) {
            for (AttachmentInfo att : attachments) {
                LookupStatus vt = att.virusTotal() != null ? att.virusTotal().lookupStatus() : LookupStatus.DISABLED;
                LookupStatus uh = att.urlHaus() != null ? att.urlHaus().lookupStatus() : LookupStatus.DISABLED;
                if (vt == LookupStatus.TIMEOUT || vt == LookupStatus.LOOKUP_FAILED
                        || uh == LookupStatus.TIMEOUT || uh == LookupStatus.LOOKUP_FAILED) {
                    anyTimeoutOrFailed = true;
                }
                if (att.virusTotal() != null && !att.virusTotal().enabled()) {
                    anyMissingApiKey = true;
                }
                if (vt == LookupStatus.DISABLED || vt == LookupStatus.RATE_LIMITED || vt == LookupStatus.STALE
                        || uh == LookupStatus.DISABLED || uh == LookupStatus.RATE_LIMITED || uh == LookupStatus.STALE) {
                    anyDisabledOrRateOrStale = true;
                }
            }
        }

        if (anyTimeoutOrFailed) {
            return new EvalTiCoverage(CoverageCheckState.FAILED,
                    "One or more RDAP, DNSBL, or threat-intelligence lookups timed out or failed");
        }
        if (anyMissingApiKey) {
            return new EvalTiCoverage(CoverageCheckState.UNAVAILABLE,
                    "Unconfigured external API key(s) for VirusTotal and/or AbuseIPDB; commercial TI not checked");
        }
        if (anyDisabledOrRateOrStale) {
            return new EvalTiCoverage(CoverageCheckState.UNAVAILABLE,
                    "One or more threat-intelligence providers were disabled, rate-limited, or served stale cache");
        }
        return new EvalTiCoverage(CoverageCheckState.COMPLETED,
                "All applicable RDAP, DNSBL, VirusTotal, AbuseIPDB, and URLhaus lookups completed");
    }

    private static boolean isArchiveAttachment(AttachmentInfo att) {
        if (att == null) return false;
        String name = att.filename() != null ? att.filename().toLowerCase(Locale.ROOT) : "";
        String mime = att.contentType() != null ? att.contentType().toLowerCase(Locale.ROOT) : "";
        String detected = att.detectedMimeType() != null ? att.detectedMimeType().toLowerCase(Locale.ROOT) : "";
        return name.endsWith(".zip") || name.endsWith(".gz") || name.endsWith(".gzip") || name.endsWith(".tar")
                || mime.contains("zip") || mime.contains("gzip") || detected.contains("zip") || detected.contains("gzip");
    }

    private ConfidenceEval evaluateConfidence(
            boolean airGapped,
            int finalRiskScore,
            AuthResults auth,
            List<DkimVerificationResult> dkimVerifications,
            List<ReceivedHop> hops,
            LiveDnsReport liveDns,
            List<RdapDomainInfo> rdapChecks,
            List<ExtractedLink> links,
            List<AttachmentInfo> attachments,
            List<Finding> findings,
            List<EvidenceCorrelation> correlations,
            List<ProviderDisagreement> intelDisagreements,
            CoverageEval coverage
    ) {
        int score = 38;
        List<String> factors = new ArrayList<>();

        // 1. Independent cryptographic DKIM carries strong local evidentiary weight
        AuthState indDkim = AuthState.fromIndependentDkimList(dkimVerifications);
        boolean dkimIndependentlyVerified = (indDkim == AuthState.PASS || indDkim == AuthState.FAIL || indDkim == AuthState.INVALID);
        if (dkimIndependentlyVerified) {
            score += 18;
            factors.add("independent cryptographic DKIM verified (" + indDkim + ")");
        } else if (indDkim == AuthState.UNAVAILABLE) {
            score -= 6;
            factors.add("DKIM public key unavailable");
        }

        // 2. Independent RFC 7208 SPF
        AuthState indSpf = AuthState.fromIndependentSpf(liveDns != null ? liveDns.spf() : null);
        boolean spfIndependentlyVerified = (indSpf == AuthState.PASS || indSpf == AuthState.FAIL
                || indSpf == AuthState.SOFTFAIL || indSpf == AuthState.PERMERROR);
        if (spfIndependentlyVerified) {
            score += 14;
            factors.add("independent RFC 7208 SPF evaluated (" + indSpf + ")");
        } else if (indSpf == AuthState.TEMPERROR) {
            score -= 10;
            factors.add("SPF DNS lookup timed out / temperror");
        } else if (!airGapped && indSpf == AuthState.UNAVAILABLE) {
            score -= 6;
            factors.add("SPF DNS verification unavailable");
        }

        // 3. Live DMARC policy discovery
        DmarcEvaluationResult dmarcEval = auth != null ? auth.dmarcEvaluation() : null;
        AuthState indDmarc = AuthState.fromIndependentDmarc(dmarcEval);
        if (dmarcEval != null && ("PUBLISHED".equals(dmarcEval.policyDiscoveryStatus()) || "NOT_PUBLISHED".equals(dmarcEval.policyDiscoveryStatus()))) {
            score += 10;
            factors.add("live DMARC DNS discovery completed");
        } else if (!airGapped && dmarcEval != null && "LOOKUP_FAILED".equals(dmarcEval.policyDiscoveryStatus())) {
            score -= 8;
            factors.add("DMARC DNS lookup failed");
        }

        if (hops != null && !hops.isEmpty()) {
            score += 8;
            factors.add(hops.size() + " Received hop(s) reconstructed");
        } else {
            score -= 10;
            factors.add("no Received routing chain");
        }

        // Distinguish MTA-reported Authentication-Results from independent verification
        boolean mtaHeaderPresent = auth != null && (!auth.rawAuthenticationHeaders().isEmpty() || auth.spf().sourceHeader() != null);
        if (mtaHeaderPresent) {
            if (dkimIndependentlyVerified || spfIndependentlyVerified) {
                score += 6;
                factors.add("corroborating historical MTA Authentication-Results header");
            } else {
                score += 2;
                factors.add("unverified MTA-reported Authentication-Results header only (not treated as independent verification)");
            }
        }

        if (airGapped) {
            score -= 14;
            factors.add("air-gapped static mode");
        } else {
            boolean rdapOk = rdapChecks != null && rdapChecks.stream()
                    .anyMatch(r -> r.lookupStatus() != null && r.lookupStatus().isCompletedTelemetry());
            if (rdapOk) {
                score += 6;
                factors.add("RDAP telemetry retrieved");
            }
            boolean anyTiTimeoutOrFail = hasTiStatus(hops, links, attachments, LookupStatus.TIMEOUT, LookupStatus.LOOKUP_FAILED);
            if (anyTiTimeoutOrFail) {
                score -= 8;
                factors.add("external TI lookup timeout/error degraded confidence");
            }
            boolean anyTiStale = hasTiStatus(hops, links, attachments, LookupStatus.STALE)
                    || (rdapChecks != null && rdapChecks.stream().anyMatch(r -> r.lookupStatus() == LookupStatus.STALE));
            if (anyTiStale) {
                score -= 4;
                factors.add("stale cached TI retained during provider outage");
            }
        }

        // 4. Finding specificity, deduplicated corroboration & heuristic-only check
        List<Finding> activePositiveFindings = findings.stream()
                .filter(f -> f.baseWeight() > 0 && !f.duplicateSuppressed())
                .toList();
        boolean hasHighSpecificityFinding = activePositiveFindings.stream()
                .anyMatch(f -> "HIGH".equalsIgnoreCase(f.confidence())
                        && (f.id().startsWith("AUTH-DKIM-")
                                || f.id().startsWith("AUTH-SPF-EVAL")
                                || f.id().startsWith("AUTH-DMARC-EVAL")
                                || f.id().startsWith("AUTH-ARC-FAIL")
                                || f.id().equals("AUTH-LAYER-CONFLICT")
                                || f.id().startsWith("INF-SPAMHAUS")
                                || f.id().startsWith("INF-VT-")
                                || f.id().startsWith("INF-ABUSE-")
                                || f.id().startsWith("LNK-URLHAUS-")
                                || f.id().startsWith("LNK-DECEPTIVE-")
                                || f.id().startsWith("ATT-VT-")
                                || f.id().startsWith("ATT-URLHAUS-")
                                || f.id().equals("ATT-MOBILECONFIG")
                                || f.id().startsWith("ATT-RTLO-")
                                || f.id().startsWith("ATT-MISMATCH-")
                                || f.id().startsWith("ATT-ZIPBOMB-")));

        boolean heuristicOnlyConclusion = finalRiskScore >= 25
                && !hasHighSpecificityFinding
                && (!dkimIndependentlyVerified || !spfIndependentlyVerified);
        if (heuristicOnlyConclusion) {
            score -= 10;
            factors.add("assessment relies on heuristic/header signals without independent protocol or TI verification");
        }

        if (!correlations.isEmpty()) {
            int corrBoost = heuristicOnlyConclusion ? 4 : 10;
            score += corrBoost;
            factors.add(correlations.size() + " multi-category correlation pattern(s) across deduplicated findings");
        } else if (activePositiveFindings.size() >= 3 && !heuristicOnlyConclusion) {
            score += 6;
            factors.add(activePositiveFindings.size() + " independent non-duplicate findings");
        }

        // 5. Contradictory evidence checks (also bound ceiling so pre-clamp telemetry sums cannot mask contradictions)
        int maxCeiling = 95;
        if (finalRiskScore >= 25
                && indSpf == AuthState.PASS
                && indDkim == AuthState.PASS
                && indDmarc == AuthState.PASS) {
            score -= 18;
            maxCeiling = Math.min(maxCeiling, 74);
            factors.add("contradictory evidence: independent SPF, DKIM, and DMARC all passed despite suspicious content/link indicators");
        }
        if (intelDisagreements != null && !intelDisagreements.isEmpty()) {
            score -= 12;
            maxCeiling = Math.min(maxCeiling, 80);
            factors.add(intelDisagreements.size() + " conflicting threat-intelligence provider verdict(s)");
        }

        score = Math.max(15, Math.min(maxCeiling, score));
        String level = score >= 75 ? "HIGH" : (score >= 50 ? "MEDIUM" : "LOW");
        return new ConfidenceEval(level, score, String.join("; ", factors) + " (Coverage: " + coverage.score() + "%).");
    }

    private static boolean hasTiStatus(
            List<ReceivedHop> hops,
            List<ExtractedLink> links,
            List<AttachmentInfo> attachments,
            LookupStatus... targets
    ) {
        Set<LookupStatus> set = Set.of(targets);
        if (hops != null) {
            for (ReceivedHop h : hops) {
                for (IpEnrichment ip : h.enrichedIps()) {
                    if (ip == null || ip.internal()) continue;
                    if (ip.spamhaus() != null && set.contains(ip.spamhaus().lookupStatus())) return true;
                    if (ip.virusTotal() != null && set.contains(ip.virusTotal().lookupStatus())) return true;
                    if (ip.abuseIpDb() != null && set.contains(ip.abuseIpDb().lookupStatus())) return true;
                }
            }
        }
        if (links != null) {
            for (ExtractedLink l : links) {
                if (l.urlHaus() != null && set.contains(l.urlHaus().lookupStatus())) return true;
            }
        }
        if (attachments != null) {
            for (AttachmentInfo a : attachments) {
                if (a.virusTotal() != null && set.contains(a.virusTotal().lookupStatus())) return true;
                if (a.urlHaus() != null && set.contains(a.urlHaus().lookupStatus())) return true;
            }
        }
        return false;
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
        long positiveCount = findings.stream().filter(f -> f.baseWeight() > 0 && !f.duplicateSuppressed()).count();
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
