package com.eml.analyzer.service;

import com.eml.analyzer.analyzer.AuthenticationAnalyzer;
import com.eml.analyzer.analyzer.PhishingContentAnalyzer;
import com.eml.analyzer.analyzer.RoutingTimelineAnalyzer;
import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.integration.ThreatIntelVerdict;
import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.AuthenticationLayerSummary;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DmarcEvaluationResult;
import com.eml.analyzer.model.DnsDkimKeyRecord;
import com.eml.analyzer.model.DnsDmarcRecord;
import com.eml.analyzer.model.DnsSpfRecord;
import com.eml.analyzer.model.DomainMismatchWarning;
import com.eml.analyzer.model.EvidenceIntegritySummary;
import com.eml.analyzer.model.EvidenceRecord;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.ForensicTimelineEvent;
import com.eml.analyzer.model.HeaderEntry;
import com.eml.analyzer.model.IocGraphData;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.model.LookupProvenance;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.model.ProviderDisagreement;
import com.eml.analyzer.model.RdapDomainInfo;
import com.eml.analyzer.model.ReceivedHop;
import com.eml.analyzer.model.SpamhausResult;
import com.eml.analyzer.model.UrlHausResult;
import com.eml.analyzer.model.VirusTotalResult;
import com.eml.analyzer.security.AnalysisResourceCoordinator;
import com.eml.analyzer.security.AnalysisResourceCoordinator.LookupHandle;
import com.eml.analyzer.util.CustodyHashChain;
import com.eml.analyzer.util.DomainUtils;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.eml.analyzer.util.IpAddressUtils;
import com.eml.analyzer.util.MimeParameterDecoder;
import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Core Analysis Orchestrator coordinating header extraction, analyzers, bounded parallel
 * threat intelligence enrichment, evidence correlation, explainable scoring, forensic timeline
 * construction, IOC graph generation, write-once evidence archival, and exports.
 *
 * <h2>Forensic Integrity &amp; Data Provenance</h2>
 * <p><b>Operations performed directly on the Original Artifact ({@link OriginalArtifact#rawBytes()}):</b></p>
 * <ol>
 *   <li>Streaming byte-ceiling enforcement ({@code <= 25 MB} per file, {@code <= 75 MB} per batch).</li>
 *   <li>Binary magic-byte signature &amp; header NUL/control-byte inspection ({@code UploadSecurityValidator}).</li>
 *   <li>Cryptographic evidence {@code SHA-256} calculation over raw untouched bytes prior to character decoding,
 *       plus deterministic {@code CASE-<SHA256_12>} identifier generation.</li>
 *   <li>Write-once, unmodified byte archival in {@code evidence/objects/<evidenceId>.eml} ({@code EvidenceCustodyService}).</li>
 * </ol>
 *
 * <p><b>Operations performed exclusively on Derived / Normalized Data (never mutating original bytes):</b></p>
 * <ol>
 *   <li>Charset decoding ({@code UTF-8} with lossless {@code ISO-8859-1} fallback for legacy 8-bit messages).</li>
 *   <li>UTF-8 BOM ({@code U+FEFF}) stripping, {@code CRLF/CR -> LF} normalization, RFC 5322 header unfolding,
 *       and header count/length bounding ({@code EmailHeaderUtils.splitAndExtract}).</li>
 *   <li>RFC 6376 DKIM {@code simple}/{@code relaxed} canonicalization ({@code AuthenticationAnalyzer}).</li>
 *   <li>MIME boundary splitting, {@code base64}/{@code quoted-printable} part decoding (attachment {@code SHA-256}
 *       hashes represent the decoded attachment payload bytes), ZIP bomb inspection, and bounded QR image decoding.</li>
 *   <li>HTML link/pixel/obfuscation extraction followed by preview sanitization ({@code HtmlPreviewSanitizer}).</li>
 *   <li>IoC defanging ({@code hxxp://}, {@code [.]}) and optional analyst PII redaction ({@code PiiRedactionService}).</li>
 * </ol>
 */
@Service
public class EmlHeaderParserService {

    private static final Pattern RECEIVED_FROM_PATTERN = Pattern.compile(
            "(?i)\\bfrom\\s+([^;]+?)(?=\\s+(?:by|with|id|for|via)\\b|;|$)"
    );
    private static final Pattern RECEIVED_BY_PATTERN = Pattern.compile(
            "(?i)\\bby\\s+([^;]+?)(?=\\s+(?:with|id|for|via|from)\\b|;|$)"
    );
    private static final Pattern REPLY_FWD_PREFIX = Pattern.compile("(?i)^\\s*(re|fwd|fw)\\s*:");

    private final ReportExportService exportService;
    private final DnsForensicsService dnsForensicsService;
    private final IpEnrichmentService ipEnrichmentService;
    private final RdapService rdapService;
    private final UrlHausService urlHausService;
    private final VirusTotalService virusTotalService;
    private final AbuseIpDbService abuseIpDbService;
    private final BodyAndAttachmentParserService bodyParserService;
    private final AuthenticationAnalyzer authAnalyzer;
    private final RoutingTimelineAnalyzer routingTimelineAnalyzer;
    private final RiskScoringService riskScoringService;
    private final CaseManagementService caseManagementService;
    private final AnalysisResourceCoordinator resourceCoordinator;
    private final EvidenceCustodyService evidenceCustodyService;

    @Autowired
    public EmlHeaderParserService(
            ReportExportService exportService,
            DnsForensicsService dnsForensicsService,
            IpEnrichmentService ipEnrichmentService,
            RdapService rdapService,
            UrlHausService urlHausService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService,
            BodyAndAttachmentParserService bodyParserService,
            AuthenticationAnalyzer authAnalyzer,
            RoutingTimelineAnalyzer routingTimelineAnalyzer,
            RiskScoringService riskScoringService,
            CaseManagementService caseManagementService,
            AnalysisResourceCoordinator resourceCoordinator,
            EvidenceCustodyService evidenceCustodyService
    ) {
        this.exportService = exportService;
        this.dnsForensicsService = dnsForensicsService;
        this.ipEnrichmentService = ipEnrichmentService;
        this.rdapService = rdapService;
        this.urlHausService = urlHausService;
        this.virusTotalService = virusTotalService;
        this.abuseIpDbService = abuseIpDbService;
        this.bodyParserService = bodyParserService;
        this.authAnalyzer = authAnalyzer;
        this.routingTimelineAnalyzer = routingTimelineAnalyzer;
        this.riskScoringService = riskScoringService;
        this.caseManagementService = caseManagementService;
        this.resourceCoordinator = Objects.requireNonNull(resourceCoordinator, "resourceCoordinator");
        this.evidenceCustodyService = evidenceCustodyService != null
                ? evidenceCustodyService
                : (caseManagementService != null ? caseManagementService.getEvidenceCustodyService() : null);
    }

    public EmlHeaderParserService(
            ReportExportService exportService,
            DnsForensicsService dnsForensicsService,
            IpEnrichmentService ipEnrichmentService,
            RdapService rdapService,
            UrlHausService urlHausService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService,
            BodyAndAttachmentParserService bodyParserService,
            AuthenticationAnalyzer authAnalyzer,
            RoutingTimelineAnalyzer routingTimelineAnalyzer,
            RiskScoringService riskScoringService,
            CaseManagementService caseManagementService,
            AnalysisResourceCoordinator resourceCoordinator
    ) {
        this(
                exportService,
                dnsForensicsService,
                ipEnrichmentService,
                rdapService,
                urlHausService,
                virusTotalService,
                abuseIpDbService,
                bodyParserService,
                authAnalyzer,
                routingTimelineAnalyzer,
                riskScoringService,
                caseManagementService,
                resourceCoordinator,
                caseManagementService != null ? caseManagementService.getEvidenceCustodyService() : null
        );
    }

    public EmlHeaderParserService(
            ReportExportService exportService,
            DnsForensicsService dnsForensicsService,
            IpEnrichmentService ipEnrichmentService,
            RdapService rdapService,
            UrlHausService urlHausService,
            VirusTotalService virusTotalService,
            AbuseIpDbService abuseIpDbService,
            BodyAndAttachmentParserService bodyParserService,
            AuthenticationAnalyzer authAnalyzer,
            RoutingTimelineAnalyzer routingTimelineAnalyzer,
            RiskScoringService riskScoringService,
            CaseManagementService caseManagementService
    ) {
        this(
                exportService,
                dnsForensicsService,
                ipEnrichmentService,
                rdapService,
                urlHausService,
                virusTotalService,
                abuseIpDbService,
                bodyParserService,
                authAnalyzer,
                routingTimelineAnalyzer,
                riskScoringService,
                caseManagementService,
                AnalysisResourceCoordinator.defaultCoordinator()
        );
    }

    @PreDestroy
    public void shutdown() {
        resourceCoordinator.close();
    }

    public AnalysisResult analyze(String rawInput, String sourceName) {
        return analyze(rawInput, sourceName, false);
    }

    public AnalysisResult analyze(String rawInput, String sourceName, boolean airGapped) {
        if (rawInput == null || rawInput.isBlank()) {
            throw new IllegalArgumentException("Input headers or .eml content cannot be empty.");
        }
        String effectiveSource = (sourceName == null || sourceName.isBlank()) ? "raw-headers.eml" : sourceName;
        return analyze(OriginalArtifact.fromRawText(rawInput, effectiveSource), airGapped);
    }

    public AnalysisResult analyze(byte[] originalBytes, String sourceName, boolean airGapped) {
        if (originalBytes == null || originalBytes.length == 0) {
            throw new IllegalArgumentException("Uploaded .eml file is empty.");
        }
        String effectiveSource = (sourceName == null || sourceName.isBlank()) ? "uploaded.eml" : sourceName;
        return analyze(OriginalArtifact.fromUploadedBytes(originalBytes, effectiveSource), airGapped);
    }

    public AnalysisResult analyze(OriginalArtifact artifact, boolean airGapped) {
        if (artifact == null) {
            throw new IllegalArgumentException("OriginalArtifact is required.");
        }
        return resourceCoordinator.executeAnalysisBounded(() -> analyzeInternal(artifact, airGapped));
    }

    private AnalysisResult analyzeInternal(OriginalArtifact artifact, boolean airGapped) {
        long startNanos = System.nanoTime();

        // Forensic SHA-256 comes strictly from the unmodified original byte[] BEFORE decoding/normalization
        String sha256 = artifact.sha256();
        String effectiveSource = artifact.sourceName();

        EvidenceRecord acquiredEvidence = null;
        if (evidenceCustodyService != null) {
            acquiredEvidence = evidenceCustodyService.acquireEvidence(artifact).record();
            evidenceCustodyService.recordAnalysisStarted(acquiredEvidence.evidenceId(), airGapped);
        }

        final String trackedEvidenceId = acquiredEvidence != null ? acquiredEvidence.evidenceId() : null;
        try {
            return executeAnalysisPipeline(artifact, airGapped, startNanos, sha256, effectiveSource, acquiredEvidence);
        } catch (RuntimeException | Error ex) {
            if (evidenceCustodyService != null && trackedEvidenceId != null) {
                try {
                    evidenceCustodyService.recordAnalysisFailed(
                            trackedEvidenceId,
                            ex.getClass().getSimpleName(),
                            ex.getMessage()
                    );
                } catch (RuntimeException ignored) {
                }
            }
            throw ex;
        }
    }

    private AnalysisResult executeAnalysisPipeline(
            OriginalArtifact artifact,
            boolean airGapped,
            long startNanos,
            String sha256,
            String effectiveSource,
            EvidenceRecord acquiredEvidence
    ) {
        // Derived text representation for RFC 5322 / MIME parsing
        String derivedInput = artifact.decodeDerivedTextForParsing();
        if (derivedInput.isBlank()) {
            throw new IllegalArgumentException("Input headers or .eml content cannot be empty.");
        }

        EmailHeaderUtils.SplitEml split = EmailHeaderUtils.splitAndExtract(derivedInput);
        List<HeaderEntry> headers = split.headers();
        if (headers.isEmpty()) {
            throw new IllegalArgumentException("No valid RFC 5322 email headers found in input.");
        }

        String rawSubject = EmailHeaderUtils.findFirstHeader(headers, "Subject");
        String subject = MimeParameterDecoder.decodeEncodedWords(rawSubject);
        String to = EmailHeaderUtils.findFirstHeader(headers, "To");
        String date = EmailHeaderUtils.findFirstHeader(headers, "Date");
        String messageId = EmailHeaderUtils.findFirstHeader(headers, "Message-ID");
        String inReplyTo = EmailHeaderUtils.findFirstHeader(headers, "In-Reply-To");
        String references = EmailHeaderUtils.findFirstHeader(headers, "References");
        String xMailer = EmailHeaderUtils.findFirstHeader(headers, "X-Mailer");
        if (xMailer == null) xMailer = EmailHeaderUtils.findFirstHeader(headers, "User-Agent");

        boolean fakeReplyThread = subject != null
                && REPLY_FWD_PREFIX.matcher(subject).find()
                && (inReplyTo == null || inReplyTo.isBlank())
                && (references == null || references.isBlank());

        AddressInfo from = DomainUtils.parseAddress(EmailHeaderUtils.findFirstHeader(headers, "From"));
        AddressInfo returnPath = DomainUtils.parseAddress(EmailHeaderUtils.findFirstHeader(headers, "Return-Path"));
        AddressInfo replyTo = DomainUtils.parseAddress(EmailHeaderUtils.findFirstHeader(headers, "Reply-To"));

        List<DomainMismatchWarning> domainWarnings = evaluateDomainMismatches(from, returnPath, replyTo);
        boolean hasDomainMismatch = domainWarnings.stream().anyMatch(w -> !"INFO".equalsIgnoreCase(w.severity()));

        List<HeaderEntry> rawReceivedEntries = EmailHeaderUtils.findAllHeaderEntries(headers, "Received");
        List<String> allSignatureHeaders = authAnalyzer.collectAllSignatureHeadersForKeyLookup(headers);
        String spfIdentityDomain = authAnalyzer.extractSpfIdentityDomain(headers, returnPath, from);
        String candidateSpfClientIp = authAnalyzer.extractCandidateSpfClientIp(headers);

        // 1. Local static analysis on derived structures (always runs regardless of Air-Gapped mode)
        BodyAndAttachmentParserService.BodyAnalysis bodyAnalysis = bodyParserService.parse(headers, split.rawBody());
        AuthResults mtaAuthResults = authAnalyzer.parseMtaAuthenticationResults(headers);

        List<HeaderEntry> chronologicalReceived = new ArrayList<>(rawReceivedEntries);
        Collections.reverse(chronologicalReceived);

        Map<String, IpEntry> uniqueIpEntries = new LinkedHashMap<>();
        List<List<IpEntry>> hopIpLists = new ArrayList<>();
        for (HeaderEntry entry : chronologicalReceived) {
            List<IpEntry> ips = IpAddressUtils.extractIps(entry.value());
            hopIpLists.add(ips);
            for (IpEntry ip : ips) uniqueIpEntries.putIfAbsent(ip.ip(), ip);
        }

        // 2. Bounded parallel external enrichments with per-task timeouts, per-analysis caps, and guaranteed cancellation
        LiveDnsReport liveDns;
        List<RdapDomainInfo> rdapChecks = new ArrayList<>();
        Map<String, IpEnrichment> enrichedIps = new LinkedHashMap<>();
        List<ExtractedLink> enrichedLinks = new ArrayList<>();
        List<AttachmentInfo> enrichedAttachments = new ArrayList<>();

        List<LookupHandle<?>> allHandles = new ArrayList<>();
        long enrichmentDeadline = resourceCoordinator.newEnrichmentDeadlineNanos();
        try {
            LookupHandle<LiveDnsReport> dnsHandle = airGapped
                    ? LookupHandle.completed(dnsForensicsService.performLiveChecks(
                            from.domain(), spfIdentityDomain, candidateSpfClientIp, allSignatureHeaders, true))
                    : register(allHandles, resourceCoordinator.submitLookup(
                            () -> dnsForensicsService.performLiveChecks(
                                    from.domain(), spfIdentityDomain, candidateSpfClientIp, allSignatureHeaders, false),
                            () -> fallbackDnsReport(from.domain(), "Lookup executor saturated"),
                            () -> fallbackDnsReport(from.domain(), "Live DNS lookup timed out")
                    ));

            record RdapSlot(LookupHandle<RdapDomainInfo> handle) {}
            List<RdapSlot> rdapSlots = new ArrayList<>();
            Set<String> rdapRoots = new LinkedHashSet<>();
            if (from.present() && from.registrableDomain() != null && rdapRoots.add(from.registrableDomain())) {
                rdapSlots.add(new RdapSlot(submitRdapBounded(allHandles, "From", from.domain(), airGapped)));
            }
            if (replyTo.present() && replyTo.registrableDomain() != null && rdapRoots.add(replyTo.registrableDomain())) {
                rdapSlots.add(new RdapSlot(submitRdapBounded(allHandles, "Reply-To", replyTo.domain(), airGapped)));
            }

            Map<String, LookupHandle<IpEnrichment>> ipHandles = new LinkedHashMap<>();
            int publicIpLookups = 0;
            for (IpEntry ip : uniqueIpEntries.values()) {
                if (airGapped || ip.internal()) {
                    ipHandles.put(ip.ip(), LookupHandle.completed(ipEnrichmentService.enrich(ip, airGapped)));
                } else if (publicIpLookups >= AnalysisResourceCoordinator.MAX_IP_LOOKUPS_PER_ANALYSIS) {
                    ipHandles.put(ip.ip(), LookupHandle.completed(fallbackIpEnrichment(
                            ip, LookupStatus.RATE_LIMITED, "Per-analysis IP lookup limit ("
                                    + AnalysisResourceCoordinator.MAX_IP_LOOKUPS_PER_ANALYSIS + ") reached")));
                } else {
                    publicIpLookups++;
                    ipHandles.put(ip.ip(), register(allHandles, resourceCoordinator.submitLookup(
                            () -> ipEnrichmentService.enrich(ip, false),
                            () -> fallbackIpEnrichment(ip, LookupStatus.RATE_LIMITED, "Lookup executor saturated"),
                            () -> fallbackIpEnrichment(ip, LookupStatus.TIMEOUT, "IP enrichment timed out")
                    )));
                }
            }

            List<LookupHandle<ExtractedLink>> linkHandles = new ArrayList<>(bodyAnalysis.links().size());
            int linkLookupCount = 0;
            for (ExtractedLink link : bodyAnalysis.links()) {
                String queryUrl = link.normalizedUrl() != null ? link.normalizedUrl() : link.rawUrl();
                boolean doQuery = !airGapped
                        && linkLookupCount < AnalysisResourceCoordinator.MAX_LINK_LOOKUPS_PER_ANALYSIS
                        && queryUrl != null;
                if (doQuery) {
                    linkLookupCount++;
                    linkHandles.add(register(allHandles, resourceCoordinator.submitLookup(
                            () -> withUrlHaus(link, urlHausService.checkUrl(queryUrl, false)),
                            () -> withUrlHaus(link, UrlHausResult.skipped("url", LookupStatus.RATE_LIMITED, "Lookup executor saturated")),
                            () -> withUrlHaus(link, UrlHausResult.skipped("url", LookupStatus.TIMEOUT, "URLhaus lookup timed out"))
                    )));
                } else {
                    LookupStatus skipSt = airGapped ? LookupStatus.AIR_GAPPED : LookupStatus.NOT_APPLICABLE;
                    linkHandles.add(LookupHandle.completed(
                            withUrlHaus(link, UrlHausResult.skipped("url", skipSt,
                                    airGapped ? "Air-gapped mode active" : "Per-analysis link lookup limit or non-HTTP URL"))));
                }
            }

            List<LookupHandle<AttachmentInfo>> attHandles = new ArrayList<>(bodyAnalysis.attachments().size());
            int attLookupCount = 0;
            for (AttachmentInfo att : bodyAnalysis.attachments()) {
                if (airGapped) {
                    attHandles.add(LookupHandle.completed(withAttachmentIntel(
                            att,
                            virusTotalService.checkFileHash(att.sha256(), true),
                            urlHausService.checkPayloadHash(att.sha256(), true)
                    )));
                } else if (attLookupCount >= AnalysisResourceCoordinator.MAX_ATTACHMENT_LOOKUPS_PER_ANALYSIS) {
                    attHandles.add(LookupHandle.completed(withAttachmentIntel(
                            att,
                            VirusTotalResult.skipped("file", att.sha256(), LookupStatus.RATE_LIMITED, "Per-analysis attachment lookup limit reached"),
                            UrlHausResult.skipped("payload", LookupStatus.RATE_LIMITED, "Per-analysis attachment lookup limit reached")
                    )));
                } else {
                    attLookupCount++;
                    attHandles.add(register(allHandles, resourceCoordinator.submitLookup(
                            () -> withAttachmentIntel(
                                    att,
                                    virusTotalService.checkFileHash(att.sha256(), false),
                                    urlHausService.checkPayloadHash(att.sha256(), false)
                            ),
                            () -> withAttachmentIntel(
                                    att,
                                    VirusTotalResult.skipped("file", att.sha256(), LookupStatus.RATE_LIMITED, "Lookup executor saturated"),
                                    UrlHausResult.skipped("payload", LookupStatus.RATE_LIMITED, "Lookup executor saturated")
                            ),
                            () -> withAttachmentIntel(
                                    att,
                                    VirusTotalResult.skipped("file", att.sha256(), LookupStatus.TIMEOUT, "Attachment enrichment timed out"),
                                    UrlHausResult.skipped("payload", LookupStatus.TIMEOUT, "Attachment enrichment timed out")
                            )
                    )));
                }
            }

            liveDns = resourceCoordinator.awaitLookup(dnsHandle, enrichmentDeadline);
            for (RdapSlot slot : rdapSlots) {
                rdapChecks.add(resourceCoordinator.awaitLookup(slot.handle(), enrichmentDeadline));
            }
            for (Map.Entry<String, LookupHandle<IpEnrichment>> e : ipHandles.entrySet()) {
                enrichedIps.put(e.getKey(), resourceCoordinator.awaitLookup(e.getValue(), enrichmentDeadline));
            }
            for (LookupHandle<ExtractedLink> lh : linkHandles) {
                enrichedLinks.add(resourceCoordinator.awaitLookup(lh, enrichmentDeadline));
            }
            for (LookupHandle<AttachmentInfo> ah : attHandles) {
                enrichedAttachments.add(resourceCoordinator.awaitLookup(ah, enrichmentDeadline));
            }
        } finally {
            AnalysisResourceCoordinator.cancelAll(allHandles);
        }

        // 3. Independent cryptographic DKIM verification, ARC chain verification & RFC 7489 DMARC alignment evaluation
        List<DkimVerificationResult> dkimVerifications = authAnalyzer.verifyDkimSignatures(
                headers, split.rawHeaderLines(), split.rawBody(), liveDns.dkimKeys(), airGapped
        );
        ArcValidationResult arcValidation = authAnalyzer.verifyArcChain(
                headers, split.rawHeaderLines(), split.rawBody(), liveDns.dkimKeys(), airGapped
        );
        DmarcEvaluationResult dmarcEval = authAnalyzer.evaluateDmarc(
                headers, from, returnPath, mtaAuthResults, dkimVerifications, liveDns, airGapped
        );
        AuthenticationLayerSummary layerSummary = authAnalyzer.buildLayerSummary(
                headers, mtaAuthResults, dkimVerifications, arcValidation, dmarcEval, liveDns
        );
        AuthResults authResults = new AuthResults(
                mtaAuthResults.spf(),
                mtaAuthResults.dkim(),
                mtaAuthResults.dmarc(),
                mtaAuthResults.rawAuthenticationHeaders(),
                dmarcEval,
                layerSummary
        );

        // 4. Build chronological Received hops + delay/clock-skew calculation
        List<ReceivedHop> receivedHops = new ArrayList<>();
        ZonedDateTime prevTime = null;
        for (int i = 0; i < chronologicalReceived.size(); i++) {
            HeaderEntry entry = chronologicalReceived.get(i);
            String raw = entry.value();
            String fromHost = extractGroup(RECEIVED_FROM_PATTERN, raw);
            String byHost = extractGroup(RECEIVED_BY_PATTERN, raw);
            String timestamp = extractTimestamp(raw);
            ZonedDateTime curTime = routingTimelineAnalyzer.parseRfc2822Timestamp(timestamp);

            Long delay = null;
            boolean skew = false;
            if (prevTime != null && curTime != null) {
                delay = Duration.between(prevTime, curTime).getSeconds();
                if (delay < -60) skew = true;
            }
            if (curTime != null) prevTime = curTime;

            List<IpEntry> ips = hopIpLists.get(i);
            List<IpEnrichment> enrichedList = ips.stream().map(ip -> enrichedIps.get(ip.ip())).toList();
            receivedHops.add(new ReceivedHop(i + 1, fromHost, byHost, timestamp, delay, skew, ips, enrichedList, raw, entry.startLine(), entry.endLine()));
        }

        List<IpEntry> orderedIps = collectOrderedIps(receivedHops);
        String analyzedAt = ZonedDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z"));
        List<ProviderDisagreement> intelDisagreements = detectProviderDisagreements(enrichedIps, enrichedAttachments);

        boolean hasHtmlBody = (bodyAnalysis.htmlBodyPreview() != null && !bodyAnalysis.htmlBodyPreview().isBlank())
                || (bodyAnalysis.htmlVisibleText() != null && !bodyAnalysis.htmlVisibleText().isBlank());

        // 5. Standardized Findings, Evidence Correlation & Explainable Risk Assessment
        RiskScoringService.ScoringOutput scoring = riskScoringService.evaluate(
                headers, from, returnPath, replyTo, domainWarnings, authResults, dkimVerifications, arcValidation,
                liveDns, rdapChecks, receivedHops, enrichedLinks, bodyAnalysis.trackingPixels(), bodyAnalysis.qrCodeFindings(),
                enrichedAttachments, bodyAnalysis.multipartMismatch(), bodyAnalysis.multipartSimilarity(),
                bodyAnalysis.htmlFindings(), fakeReplyThread, airGapped, analyzedAt,
                new PhishingContentAnalyzer.PhishingContentSignals(
                        subject, bodyAnalysis.plainTextBody(), bodyAnalysis.htmlVisibleText(),
                        bodyAnalysis.imageAltTexts(), bodyAnalysis.imageFilenames()),
                intelDisagreements,
                hasHtmlBody
        );

        // 6. Forensic Timeline & IOC Relationship Graph
        List<ForensicTimelineEvent> timeline = routingTimelineAnalyzer.buildTimeline(date, receivedHops, rdapChecks, analyzedAt, airGapped);
        IocGraphData iocGraph = routingTimelineAnalyzer.buildIocRelationshipGraph(
                effectiveSource, scoring.riskAssessment().riskScore(), from, returnPath, replyTo,
                hasDomainMismatch, receivedHops, enrichedLinks, enrichedAttachments
        );

        long processingTimeMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
        String caseId = "CASE-" + sha256.substring(0, 12).toUpperCase();
        String lookupIsoTs = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        String analyzedAtUtc = CustodyHashChain.nowUtc();
        List<LookupProvenance> externalLookups = buildLookupProvenance(
                liveDns, rdapChecks, enrichedIps, enrichedLinks, enrichedAttachments, lookupIsoTs
        );

        String evidenceId = acquiredEvidence != null ? acquiredEvidence.evidenceId() : null;
        EvidenceIntegritySummary integritySummary = null;
        if (evidenceCustodyService != null && evidenceId != null) {
            EvidenceRecord latestEv = evidenceCustodyService.getEvidence(evidenceId).orElse(acquiredEvidence);
            integritySummary = evidenceCustodyService.buildIntegritySummary(latestEv, caseId, analyzedAtUtc);
        }

        AnalysisResult draft = new AnalysisResult(
                caseId, effectiveSource, sha256, analyzedAt, processingTimeMs, airGapped, false,
                subject, to, date, messageId, xMailer,
                from, returnPath, replyTo, hasDomainMismatch, domainWarnings,
                scoring.riskAssessment(), scoring.riskAssessment().riskScore(), scoring.riskAssessment().riskLevel(),
                scoring.riskAssessment().categoryScores(), scoring.riskAssessment().executiveSummary(),
                scoring.mitreTechniques(), scoring.findings(), scoring.correlations(),
                timeline, iocGraph, receivedHops, orderedIps, authResults, dkimVerifications, arcValidation,
                liveDns, rdapChecks, enrichedLinks, bodyAnalysis.trackingPixels(), bodyAnalysis.qrCodeFindings(),
                enrichedAttachments, bodyAnalysis.mimeTree(), bodyAnalysis.multipartMismatch(),
                bodyAnalysis.multipartSimilarity(), bodyAnalysis.htmlFindings(), bodyAnalysis.htmlBodyPreview(),
                fakeReplyThread, virusTotalService.isEnabled(), abuseIpDbService.isEnabled(),
                headers, split.rawHeaderLines(), "", "", "", "", externalLookups,
                evidenceId, integritySummary, intelDisagreements
        );

        String reportGenUtc = CustodyHashChain.nowUtc();
        String markdown = exportService.generateMarkdown(draft, reportGenUtc);
        String stix = exportService.generateStix21Bundle(draft, reportGenUtc);
        String yara = exportService.generateYaraRule(draft, reportGenUtc);
        String postfix = exportService.generatePostfixRules(draft, reportGenUtc);

        AnalysisResult finalized = new AnalysisResult(
                draft.caseId(), draft.sourceName(), draft.sha256(), draft.analyzedAt(), draft.processingTimeMs(), draft.airGapped(), false,
                draft.subject(), draft.to(), draft.date(), draft.messageId(), draft.xMailer(),
                draft.from(), draft.returnPath(), draft.replyTo(), draft.hasDomainMismatch(), draft.domainWarnings(),
                draft.riskAssessment(), draft.riskScore(), draft.riskLevel(),
                draft.categoryScores(), draft.socVerdict(),
                draft.mitreTechniques(), draft.findings(), draft.correlations(),
                draft.timeline(), draft.iocGraph(), draft.receivedHops(), draft.orderedIpAddresses(),
                draft.authenticationResults(), draft.dkimVerifications(), draft.arcValidation(),
                draft.liveDns(), draft.rdapChecks(), draft.extractedLinks(), draft.trackingPixels(), draft.qrCodeFindings(),
                draft.attachments(), draft.mimeTree(), draft.multipartMismatch(),
                draft.multipartSimilarity(), draft.htmlFindings(), draft.htmlBodyPreview(),
                draft.fakeReplyThread(), draft.vtEnabled(), draft.abuseIpDbEnabled(),
                draft.allHeaders(), draft.rawHeaderLines(), markdown, stix, yara, postfix, draft.externalLookups(),
                evidenceId, integritySummary, draft.intelDisagreements()
        );

        // Persist case metadata & derived report snapshots, binding the Evidence ID to the Case
        if (caseManagementService != null) {
            caseManagementService.createOrUpdateFromAnalysis(finalized, artifact);
        }

        if (evidenceCustodyService != null && evidenceId != null) {
            Map<String, String> generatedReportHashes = new LinkedHashMap<>();
            generatedReportHashes.put("markdown", EmailHeaderUtils.sha256Hex(markdown));
            generatedReportHashes.put("postfix", EmailHeaderUtils.sha256Hex(postfix));
            generatedReportHashes.put("stix_2_1", EmailHeaderUtils.sha256Hex(stix));
            generatedReportHashes.put("yara", EmailHeaderUtils.sha256Hex(yara));
            evidenceCustodyService.recordReportGenerated(evidenceId, caseId, generatedReportHashes, false);
            evidenceCustodyService.recordAnalysisCompleted(
                    evidenceId,
                    caseId,
                    finalized.riskScore(),
                    finalized.riskLevel(),
                    finalized.riskAssessment().automatedVerdict(),
                    finalized.findings().size(),
                    processingTimeMs
            );
        }
        return finalized;
    }

    private static <T> LookupHandle<T> register(List<LookupHandle<?>> registry, LookupHandle<T> handle) {
        registry.add(handle);
        return handle;
    }

    private LookupHandle<RdapDomainInfo> submitRdapBounded(
            List<LookupHandle<?>> registry,
            String sourceField,
            String domain,
            boolean airGapped
    ) {
        if (airGapped) {
            return LookupHandle.completed(rdapService.lookupDomain(sourceField, domain, true));
        }
        String nowIso = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        return register(registry, resourceCoordinator.submitLookup(
                () -> rdapService.lookupDomain(sourceField, domain, false),
                () -> new RdapDomainInfo(sourceField, domain, false, false, LookupStatus.RATE_LIMITED, null, null, false, null, nowIso, "Lookup executor saturated"),
                () -> new RdapDomainInfo(sourceField, domain, true, false, LookupStatus.TIMEOUT, null, null, false, null, nowIso, "RDAP lookup timed out")
        ));
    }

    private static LiveDnsReport fallbackDnsReport(String fromDomain, String reason) {
        return new LiveDnsReport(
                false,
                fromDomain,
                new DnsSpfRecord(fromDomain, false, null, null, "WARN", reason,
                        fromDomain, null, "TEMPERROR", null, 0, List.of(), reason),
                new DnsDmarcRecord(fromDomain != null ? "_dmarc." + fromDomain : null, false, null, "none",
                        null, null, null, "LOOKUP_FAILED", reason, "r", "r", false),
                List.of(),
                List.of(),
                false,
                false,
                null,
                fromDomain != null ? "default._bimi." + fromDomain : null
        );
    }

    private static IpEnrichment fallbackIpEnrichment(IpEntry ip, LookupStatus status, String reason) {
        return new IpEnrichment(
                ip.ip(),
                ip.version(),
                false,
                status == LookupStatus.TIMEOUT ? "TIMEOUT" : "SKIPPED",
                "N/A",
                "--",
                reason,
                "N/A",
                reason,
                false,
                new SpamhausResult(ip.ip(), false, false, status, List.of(), reason),
                VirusTotalResult.skipped("ip", ip.ip(), status, reason),
                AbuseIpDbResult.skipped(ip.ip(), status, reason)
        );
    }

    private static ExtractedLink withUrlHaus(ExtractedLink link, UrlHausResult uh) {
        return new ExtractedLink(
                link.rawUrl(), link.defangedUrl(), link.displayText(), link.targetHost(), link.displayHost(),
                link.deceptiveMismatch(), link.punycodeHost(), link.decodedHost(), link.sourcePart(), link.note(), uh,
                link.normalizedUrl(), link.visibleUrl(), link.embeddedCredentials(),
                link.entityDecoded(), link.percentEncoded(), link.defangedInSource()
        );
    }

    private static AttachmentInfo withAttachmentIntel(AttachmentInfo att, VirusTotalResult vt, UrlHausResult uh) {
        return new AttachmentInfo(
                att.filename(), att.contentType(), att.sizeBytes(), att.sha256(),
                att.suspicious(), att.rtloDetected(), att.doubleExtension(),
                att.encryptedZip(), att.zipBombDetected(), att.riskNote(), vt, uh,
                att.declaredFilename(), att.detectedMimeType(), att.contentTypeMismatch(),
                att.duplicateFilename(), att.emptyPayload(), att.malformedEncoding()
        );
    }

    private List<LookupProvenance> buildLookupProvenance(
            LiveDnsReport liveDns,
            List<RdapDomainInfo> rdapChecks,
            Map<String, IpEnrichment> enrichedIps,
            List<ExtractedLink> links,
            List<AttachmentInfo> attachments,
            String defaultIsoTimestamp
    ) {
        List<LookupProvenance> list = new ArrayList<>();
        long defaultDnsTtl = DnsForensicsService.CACHE_TTL_MS / 1000L;

        if (liveDns != null) {
            if (liveDns.spf() != null && liveDns.spf().queryDomain() != null) {
                DnsSpfRecord spf = liveDns.spf();
                String ev = spf.evaluationResult() != null ? spf.evaluationResult() : "NONE";
                LookupStatus st = liveDns.airGapped() || "AIR_GAPPED".equals(ev) ? LookupStatus.AIR_GAPPED
                        : ("DISABLED".equals(ev) ? LookupStatus.DISABLED
                        : ("TEMPERROR".equals(ev) ? (spf.error() != null && spf.error().toLowerCase().contains("timed out") ? LookupStatus.TIMEOUT : LookupStatus.LOOKUP_FAILED)
                        : ("FAIL".equals(ev) || "PERMERROR".equals(ev) ? LookupStatus.SUSPICIOUS
                        : (spf.found() ? LookupStatus.CLEAN : LookupStatus.NO_RESULT))));
                boolean cached = st.isCompletedTelemetry() && dnsForensicsService.isDnsRecordCached(spf.queryDomain(), "TXT");
                Map<String, String> meta = new LinkedHashMap<>();
                meta.put("evaluationResult", ev);
                meta.put("dnsLookupCount", String.valueOf(spf.dnsLookupCount()));
                if (spf.evaluatedClientIp() != null) meta.put("clientIp", spf.evaluatedClientIp());
                list.add(new LookupProvenance(
                        "DNS_SPF", "DOMAIN", spf.queryDomain(), "Current DNS (TXT / RFC 7208)", defaultIsoTimestamp,
                        st, ThreatIntelVerdict.fromLookupStatus(st, false),
                        spf.found() ? ("eval=" + ev + " (" + spf.record() + ")") : ("eval=" + ev),
                        null,
                        st.isCompletedTelemetry() ? 0L : null,
                        st.isCompletedTelemetry() ? defaultDnsTtl : null,
                        spf.error(), cached, false, meta
                ));
            }
            if (liveDns.dmarc() != null && liveDns.dmarc().queryDomain() != null) {
                DnsDmarcRecord dm = liveDns.dmarc();
                String dst = dm.status() != null ? dm.status() : "NOT_PUBLISHED";
                LookupStatus st = liveDns.airGapped() || "AIR_GAPPED".equals(dst) ? LookupStatus.AIR_GAPPED
                        : ("DISABLED".equals(dst) ? LookupStatus.DISABLED
                        : ("LOOKUP_FAILED".equals(dst) ? (dm.error() != null && dm.error().toLowerCase().contains("timed out") ? LookupStatus.TIMEOUT : LookupStatus.LOOKUP_FAILED)
                        : ("INVALID_POLICY".equals(dst) ? LookupStatus.SUSPICIOUS
                        : (dm.found() ? LookupStatus.CLEAN : LookupStatus.NO_RESULT))));
                boolean cached = st.isCompletedTelemetry() && dnsForensicsService.isDnsRecordCached(dm.queryDomain(), "TXT");
                Map<String, String> meta = new LinkedHashMap<>();
                meta.put("status", dst);
                if (dm.policy() != null) meta.put("policy", dm.policy());
                list.add(new LookupProvenance(
                        "DNS_DMARC", "DOMAIN", dm.queryDomain(), "Current DNS (TXT / RFC 7489)", defaultIsoTimestamp,
                        st, ThreatIntelVerdict.fromLookupStatus(st, false),
                        dm.found() ? (dst + " (" + dm.record() + ")") : dst,
                        null,
                        st.isCompletedTelemetry() ? 0L : null,
                        st.isCompletedTelemetry() ? defaultDnsTtl : null,
                        dm.error(), cached, false, meta
                ));
            }
            if (liveDns.dkimKeys() != null) {
                for (DnsDkimKeyRecord dk : liveDns.dkimKeys()) {
                    LookupStatus st = dk.lookupFailed()
                            ? (dk.error() != null && dk.error().toLowerCase().contains("timed out") ? LookupStatus.TIMEOUT : LookupStatus.LOOKUP_FAILED)
                            : (dk.hasPublicKey() ? LookupStatus.CLEAN : (dk.found() ? LookupStatus.SUSPICIOUS : LookupStatus.NO_RESULT));
                    boolean cached = st.isCompletedTelemetry() && dnsForensicsService.isDnsRecordCached(dk.queryHost(), "TXT");
                    Map<String, String> meta = new LinkedHashMap<>();
                    if (dk.selector() != null) meta.put("selector", dk.selector());
                    if (dk.domain() != null) meta.put("domain", dk.domain());
                    if (dk.keyType() != null) meta.put("keyType", dk.keyType());
                    list.add(new LookupProvenance(
                            "DNS_DKIM_KEY", "DOMAIN", dk.queryHost(), "Current DNS (TXT / RFC 6376)", defaultIsoTimestamp,
                            st, ThreatIntelVerdict.fromLookupStatus(st, false),
                            dk.status(), null,
                            st.isCompletedTelemetry() ? 0L : null,
                            st.isCompletedTelemetry() ? defaultDnsTtl : null,
                            dk.error(), cached, false, meta
                    ));
                }
            }
        }

        if (rdapChecks != null) {
            for (RdapDomainInfo r : rdapChecks) {
                if (r.domain() == null) continue;
                boolean stale = r.lookupStatus() == LookupStatus.STALE;
                String ts = r.lookupTimestamp() != null ? r.lookupTimestamp() : defaultIsoTimestamp;
                Long fresh = computeFreshnessSeconds(r.queried(), r.cacheTtlSeconds(), RdapService.CACHE_TTL_MS, ts, defaultIsoTimestamp, stale);
                Map<String, String> meta = new LinkedHashMap<>();
                if (r.sourceField() != null) meta.put("sourceField", r.sourceField());
                if (r.registrationDate() != null) meta.put("registrationDate", r.registrationDate());
                if (r.ageDays() != null) meta.put("ageDays", String.valueOf(r.ageDays()));
                meta.put("newlyRegistered", String.valueOf(r.newlyRegistered()));
                if (r.registrar() != null) meta.put("registrar", r.registrar());
                String ret = r.found()
                        ? ((stale ? "STALE: " : "") + "registered=" + r.registrationDate() + ", ageDays=" + r.ageDays())
                        : r.lookupStatus().name();
                list.add(new LookupProvenance(
                        "RDAP_DOMAIN", "DOMAIN", r.domain(), "RDAP Registry (rdap.org)",
                        ts, r.lookupStatus(), ThreatIntelVerdict.fromLookupStatus(r.lookupStatus(), stale),
                        ret, null, fresh, r.cacheTtlSeconds(), r.error(), r.cached(), stale, meta
                ));
            }
        }

        if (enrichedIps != null) {
            for (IpEnrichment ip : enrichedIps.values()) {
                if (ip == null || ip.internal()) continue;
                String baseIpTs = ip.lookupTimestamp() != null ? ip.lookupTimestamp() : defaultIsoTimestamp;

                LookupStatus ptrSt = ip.ptrLookupStatus();
                if (ptrSt != null && ptrSt != LookupStatus.NOT_APPLICABLE) {
                    boolean ptrQueried = ptrSt.isCompletedTelemetry() || ptrSt == LookupStatus.TIMEOUT || ptrSt == LookupStatus.LOOKUP_FAILED;
                    Long ptrTtl = ptrSt.isCompletedTelemetry()
                            ? (ip.cacheTtlSeconds() != null ? ip.cacheTtlSeconds() : IpEnrichmentService.CACHE_TTL_MS / 1000L)
                            : null;
                    Long ptrFresh = computeFreshnessSeconds(ptrQueried, ptrTtl, IpEnrichmentService.CACHE_TTL_MS, baseIpTs, defaultIsoTimestamp, false);
                    Map<String, String> ptrMeta = new LinkedHashMap<>();
                    if (ip.ptrRecord() != null && !ip.ptrRecord().isBlank()) {
                        ptrMeta.put("ptrRecord", ip.ptrRecord());
                    }
                    String ptrRet = (ptrSt == LookupStatus.CLEAN && ip.ptrRecord() != null && !ip.ptrRecord().isBlank())
                            ? ("PTR=" + ip.ptrRecord())
                            : ptrSt.name();
                    list.add(new LookupProvenance(
                            "DNS_PTR", "IP", ip.ip(), "Current DNS (PTR / Reverse DNS)",
                            baseIpTs, ptrSt, ThreatIntelVerdict.fromLookupStatus(ptrSt, false),
                            ptrRet, null, ptrFresh, ptrTtl,
                            ip.ptrFailureDetail(), ip.cached() && ptrSt.isCompletedTelemetry(), false, ptrMeta
                    ));
                }

                LookupStatus geoSt = ip.geoLookupStatus();
                if (geoSt != null && geoSt != LookupStatus.NOT_APPLICABLE) {
                    boolean geoQueried = geoSt.isCompletedTelemetry()
                            || geoSt == LookupStatus.TIMEOUT
                            || geoSt == LookupStatus.LOOKUP_FAILED
                            || geoSt == LookupStatus.RATE_LIMITED;
                    Long geoTtl = geoSt.isCompletedTelemetry()
                            ? (ip.cacheTtlSeconds() != null ? ip.cacheTtlSeconds() : IpEnrichmentService.CACHE_TTL_MS / 1000L)
                            : null;
                    Long geoFresh = computeFreshnessSeconds(geoQueried, geoTtl, IpEnrichmentService.CACHE_TTL_MS, baseIpTs, defaultIsoTimestamp, false);
                    Map<String, String> geoMeta = new LinkedHashMap<>();
                    if (geoSt == LookupStatus.CLEAN) {
                        if (ip.country() != null) geoMeta.put("country", ip.country());
                        if (ip.countryCode() != null) geoMeta.put("countryCode", ip.countryCode());
                        if (ip.city() != null) geoMeta.put("city", ip.city());
                        if (ip.asn() != null) geoMeta.put("asn", ip.asn());
                        if (ip.isp() != null) geoMeta.put("isp", ip.isp());
                    }
                    String geoRet = geoSt == LookupStatus.CLEAN
                            ? (ip.countryCode() + " / " + ip.asn())
                            : geoSt.name();
                    list.add(new LookupProvenance(
                            "GEOIP_LOOKUP", "IP", ip.ip(), "ip-api.com GeoIP (HTTP)",
                            baseIpTs, geoSt, ThreatIntelVerdict.fromLookupStatus(geoSt, false),
                            geoRet, null, geoFresh, geoTtl,
                            ip.geoFailureDetail(), ip.cached() && geoSt.isCompletedTelemetry(), false, geoMeta
                    ));
                }

                SpamhausResult sh = ip.spamhaus();
                if (sh != null) {
                    boolean stale = sh.lookupStatus() == LookupStatus.STALE;
                    String ts = sh.lookupTimestamp() != null ? sh.lookupTimestamp() : defaultIsoTimestamp;
                    Long fresh = computeFreshnessSeconds(sh.checked(), sh.cacheTtlSeconds(), DnsForensicsService.CACHE_TTL_MS, ts, defaultIsoTimestamp, stale);
                    Map<String, String> meta = new LinkedHashMap<>();
                    meta.put("listed", String.valueOf(sh.listed()));
                    if (sh.returnCodes() != null && !sh.returnCodes().isEmpty()) {
                        meta.put("returnCodes", String.join(",", sh.returnCodes()));
                    }
                    list.add(new LookupProvenance(
                            "DNSBL_SPAMHAUS", "IP", ip.ip(), "Spamhaus ZEN DNSBL",
                            ts, sh.lookupStatus(), ThreatIntelVerdict.fromLookupStatus(sh.lookupStatus(), stale),
                            sh.description(), null, fresh, sh.cacheTtlSeconds(),
                            sh.lookupStatus().isUnavailableOrFailed() || stale ? sh.description() : null,
                            sh.cached(), stale, meta
                    ));
                }
                VirusTotalResult vt = ip.virusTotal();
                if (vt != null) {
                    boolean stale = vt.lookupStatus() == LookupStatus.STALE;
                    String ts = vt.lookupTimestamp() != null ? vt.lookupTimestamp() : defaultIsoTimestamp;
                    Long fresh = computeFreshnessSeconds(vt.queried(), vt.cacheTtlSeconds(), VirusTotalService.CACHE_TTL_MS, ts, defaultIsoTimestamp, stale);
                    Map<String, String> meta = new LinkedHashMap<>();
                    if (vt.found()) {
                        meta.put("malicious", String.valueOf(vt.malicious()));
                        meta.put("suspicious", String.valueOf(vt.suspicious()));
                        meta.put("harmless", String.valueOf(vt.harmless()));
                        meta.put("undetected", String.valueOf(vt.undetected()));
                        meta.put("totalEngines", String.valueOf(vt.totalEngines()));
                    }
                    if (vt.reportUrl() != null) meta.put("reportUrl", vt.reportUrl());
                    String ret = vt.found()
                            ? ((stale ? "STALE: " : "") + vt.malicious() + "/" + vt.totalEngines() + " malicious")
                            : vt.lookupStatus().name();
                    list.add(new LookupProvenance(
                            "TI_VIRUSTOTAL_IP", "IP", ip.ip(), "VirusTotal API v3",
                            ts, vt.lookupStatus(), ThreatIntelVerdict.fromLookupStatus(vt.lookupStatus(), stale),
                            ret, vt.found() ? vt.malicious() : null,
                            fresh, vt.cacheTtlSeconds(), vt.error(), vt.cached(), stale, meta
                    ));
                }
                AbuseIpDbResult ab = ip.abuseIpDb();
                if (ab != null) {
                    boolean stale = ab.lookupStatus() == LookupStatus.STALE;
                    String ts = ab.lookupTimestamp() != null ? ab.lookupTimestamp() : defaultIsoTimestamp;
                    Long fresh = computeFreshnessSeconds(ab.queried(), ab.cacheTtlSeconds(), AbuseIpDbService.CACHE_TTL_MS, ts, defaultIsoTimestamp, stale);
                    boolean hasScore = ab.queried() && (ab.error() == null || stale);
                    Map<String, String> meta = new LinkedHashMap<>();
                    if (hasScore) {
                        meta.put("abuseConfidenceScore", String.valueOf(ab.abuseConfidenceScore()));
                        meta.put("totalReports", String.valueOf(ab.totalReports()));
                        meta.put("isTor", String.valueOf(ab.isTor()));
                        if (ab.usageType() != null) meta.put("usageType", ab.usageType());
                        if (ab.isp() != null) meta.put("isp", ab.isp());
                        if (ab.countryCode() != null) meta.put("countryCode", ab.countryCode());
                    }
                    if (ab.reportUrl() != null) meta.put("reportUrl", ab.reportUrl());
                    String ret = hasScore
                            ? ((stale ? "STALE: " : "") + "abuseConfidence=" + ab.abuseConfidenceScore() + "%")
                            : ab.lookupStatus().name();
                    list.add(new LookupProvenance(
                            "TI_ABUSEIPDB_IP", "IP", ip.ip(), "AbuseIPDB API v2",
                            ts, ab.lookupStatus(), ThreatIntelVerdict.fromLookupStatus(ab.lookupStatus(), stale),
                            ret, hasScore ? ab.abuseConfidenceScore() : null,
                            fresh, ab.cacheTtlSeconds(), ab.error(), ab.cached(), stale, meta
                    ));
                }
            }
        }

        if (links != null) {
            for (ExtractedLink l : links) {
                UrlHausResult uh = l.urlHaus();
                if (uh == null) continue;
                boolean stale = uh.lookupStatus() == LookupStatus.STALE;
                String ts = uh.lookupTimestamp() != null ? uh.lookupTimestamp() : defaultIsoTimestamp;
                Long fresh = computeFreshnessSeconds(uh.queried(), uh.cacheTtlSeconds(), UrlHausService.CACHE_TTL_MS, ts, defaultIsoTimestamp, stale);
                Map<String, String> meta = new LinkedHashMap<>();
                meta.put("listed", String.valueOf(uh.listed()));
                if (uh.status() != null) meta.put("queryStatus", uh.status());
                if (uh.threat() != null) meta.put("threat", uh.threat());
                if (uh.tags() != null && !uh.tags().isEmpty()) meta.put("tags", String.join(",", uh.tags()));
                if (uh.referenceUrl() != null) meta.put("referenceUrl", uh.referenceUrl());
                String ret = uh.listed()
                        ? ((stale ? "STALE: " : "") + "LISTED (" + uh.threat() + ")")
                        : uh.lookupStatus().name();
                list.add(new LookupProvenance(
                        "TI_URLHAUS_URL", "URL", l.defangedUrl(), "abuse.ch URLhaus v1",
                        ts, uh.lookupStatus(), ThreatIntelVerdict.fromLookupStatus(uh.lookupStatus(), stale),
                        ret, null, fresh, uh.cacheTtlSeconds(), uh.error(), uh.cached(), stale, meta
                ));
            }
        }

        if (attachments != null) {
            for (AttachmentInfo att : attachments) {
                VirusTotalResult vt = att.virusTotal();
                if (vt != null) {
                    boolean stale = vt.lookupStatus() == LookupStatus.STALE;
                    String ts = vt.lookupTimestamp() != null ? vt.lookupTimestamp() : defaultIsoTimestamp;
                    Long fresh = computeFreshnessSeconds(vt.queried(), vt.cacheTtlSeconds(), VirusTotalService.CACHE_TTL_MS, ts, defaultIsoTimestamp, stale);
                    Map<String, String> meta = new LinkedHashMap<>();
                    if (att.filename() != null) meta.put("filename", att.filename());
                    if (vt.found()) {
                        meta.put("malicious", String.valueOf(vt.malicious()));
                        meta.put("suspicious", String.valueOf(vt.suspicious()));
                        meta.put("harmless", String.valueOf(vt.harmless()));
                        meta.put("totalEngines", String.valueOf(vt.totalEngines()));
                    }
                    if (vt.reportUrl() != null) meta.put("reportUrl", vt.reportUrl());
                    String ret = vt.found()
                            ? ((stale ? "STALE: " : "") + vt.malicious() + "/" + vt.totalEngines() + " malicious")
                            : vt.lookupStatus().name();
                    list.add(new LookupProvenance(
                            "TI_VIRUSTOTAL_HASH", "FILE_HASH", att.sha256(), "VirusTotal API v3",
                            ts, vt.lookupStatus(), ThreatIntelVerdict.fromLookupStatus(vt.lookupStatus(), stale),
                            ret, vt.found() ? vt.malicious() : null,
                            fresh, vt.cacheTtlSeconds(), vt.error(), vt.cached(), stale, meta
                    ));
                }
                UrlHausResult uh = att.urlHaus();
                if (uh != null) {
                    boolean stale = uh.lookupStatus() == LookupStatus.STALE;
                    String ts = uh.lookupTimestamp() != null ? uh.lookupTimestamp() : defaultIsoTimestamp;
                    Long fresh = computeFreshnessSeconds(uh.queried(), uh.cacheTtlSeconds(), UrlHausService.CACHE_TTL_MS, ts, defaultIsoTimestamp, stale);
                    Map<String, String> meta = new LinkedHashMap<>();
                    if (att.filename() != null) meta.put("filename", att.filename());
                    meta.put("listed", String.valueOf(uh.listed()));
                    if (uh.status() != null) meta.put("queryStatus", uh.status());
                    if (uh.threat() != null) meta.put("threat", uh.threat());
                    if (uh.tags() != null && !uh.tags().isEmpty()) meta.put("tags", String.join(",", uh.tags()));
                    String ret = uh.listed()
                            ? ((stale ? "STALE: " : "") + "LISTED (" + uh.threat() + ")")
                            : uh.lookupStatus().name();
                    list.add(new LookupProvenance(
                            "TI_URLHAUS_HASH", "FILE_HASH", att.sha256(), "abuse.ch URLhaus v1",
                            ts, uh.lookupStatus(), ThreatIntelVerdict.fromLookupStatus(uh.lookupStatus(), stale),
                            ret, null, fresh, uh.cacheTtlSeconds(), uh.error(), uh.cached(), stale, meta
                    ));
                }
            }
        }

        return list;
    }

    public static List<ProviderDisagreement> detectProviderDisagreements(
            Map<String, IpEnrichment> enrichedIps,
            List<AttachmentInfo> attachments
    ) {
        List<ProviderDisagreement> disagreements = new ArrayList<>();

        if (enrichedIps != null) {
            for (IpEnrichment ip : enrichedIps.values()) {
                if (ip == null || ip.internal() || ip.ip() == null) continue;
                List<String> adverse = new ArrayList<>();
                List<String> clean = new ArrayList<>();
                List<String> unverified = new ArrayList<>();
                boolean hasMalicious = false;

                SpamhausResult sh = ip.spamhaus();
                if (sh != null) {
                    ThreatIntelVerdict v = ThreatIntelVerdict.fromLookupStatus(sh.lookupStatus(), sh.lookupStatus() == LookupStatus.STALE);
                    String summary = "Spamhaus ZEN DNSBL: " + v.name()
                            + (sh.description() != null && !sh.description().isBlank() ? " (" + sh.description() + ")" : "");
                    if (v.isAdverse()) {
                        adverse.add(summary);
                        if (v == ThreatIntelVerdict.MALICIOUS) hasMalicious = true;
                    } else if (v.isClean()) {
                        clean.add(summary);
                    } else {
                        unverified.add(summary);
                    }
                }

                VirusTotalResult vt = ip.virusTotal();
                if (vt != null) {
                    ThreatIntelVerdict v = ThreatIntelVerdict.fromLookupStatus(vt.lookupStatus(), vt.lookupStatus() == LookupStatus.STALE);
                    String detail = vt.found()
                            ? (vt.malicious() + "/" + vt.totalEngines() + " malicious, " + vt.suspicious() + " suspicious")
                            : vt.lookupStatus().name();
                    String summary = "VirusTotal API v3: " + v.name() + " (" + detail + ")";
                    if (v.isAdverse()) {
                        adverse.add(summary);
                        if (v == ThreatIntelVerdict.MALICIOUS) hasMalicious = true;
                    } else if (v.isClean()) {
                        clean.add(summary);
                    } else {
                        unverified.add(summary);
                    }
                }

                AbuseIpDbResult ab = ip.abuseIpDb();
                if (ab != null) {
                    ThreatIntelVerdict v = ThreatIntelVerdict.fromLookupStatus(ab.lookupStatus(), ab.lookupStatus() == LookupStatus.STALE);
                    String detail = (ab.queried() && ab.error() == null)
                            ? ("abuseConfidence=" + ab.abuseConfidenceScore() + "%, reports=" + ab.totalReports())
                            : ab.lookupStatus().name();
                    String summary = "AbuseIPDB API v2: " + v.name() + " (" + detail + ")";
                    if (v.isAdverse()) {
                        adverse.add(summary);
                        if (v == ThreatIntelVerdict.MALICIOUS) hasMalicious = true;
                    } else if (v.isClean()) {
                        clean.add(summary);
                    } else {
                        unverified.add(summary);
                    }
                }

                if (!adverse.isEmpty() && !clean.isEmpty()) {
                    disagreements.add(new ProviderDisagreement(
                            "IP",
                            ip.ip(),
                            hasMalicious ? "MALICIOUS_VS_CLEAN" : "SUSPICIOUS_VS_CLEAN",
                            adverse,
                            clean,
                            unverified,
                            "Threat-intelligence providers returned conflicting classifications for relay IP "
                                    + ip.ip() + ". Individual provider verdicts are preserved without score averaging; "
                                    + "corroborate against hop position and authentication alignment."
                    ));
                }
            }
        }

        if (attachments != null) {
            Set<String> seenHashes = new LinkedHashSet<>();
            for (AttachmentInfo att : attachments) {
                if (att == null || att.sha256() == null || !seenHashes.add(att.sha256())) continue;
                List<String> adverse = new ArrayList<>();
                List<String> clean = new ArrayList<>();
                List<String> unverified = new ArrayList<>();
                boolean hasMalicious = false;

                VirusTotalResult vt = att.virusTotal();
                if (vt != null) {
                    ThreatIntelVerdict v = ThreatIntelVerdict.fromLookupStatus(vt.lookupStatus(), vt.lookupStatus() == LookupStatus.STALE);
                    String detail = vt.found()
                            ? (vt.malicious() + "/" + vt.totalEngines() + " malicious")
                            : vt.lookupStatus().name();
                    String summary = "VirusTotal API v3: " + v.name() + " (" + detail + ")";
                    if (v.isAdverse()) {
                        adverse.add(summary);
                        if (v == ThreatIntelVerdict.MALICIOUS) hasMalicious = true;
                    } else if (v.isClean()) {
                        clean.add(summary);
                    } else {
                        unverified.add(summary);
                    }
                }

                UrlHausResult uh = att.urlHaus();
                if (uh != null) {
                    ThreatIntelVerdict v = ThreatIntelVerdict.fromLookupStatus(uh.lookupStatus(), uh.lookupStatus() == LookupStatus.STALE);
                    String detail = uh.listed() ? ("LISTED: " + uh.threat()) : uh.lookupStatus().name();
                    String summary = "abuse.ch URLhaus v1: " + v.name() + " (" + detail + ")";
                    if (v.isAdverse()) {
                        adverse.add(summary);
                        if (v == ThreatIntelVerdict.MALICIOUS) hasMalicious = true;
                    } else if (v.isClean()) {
                        clean.add(summary);
                    } else {
                        unverified.add(summary);
                    }
                }

                if (!adverse.isEmpty() && !clean.isEmpty()) {
                    disagreements.add(new ProviderDisagreement(
                            "FILE_HASH",
                            att.sha256(),
                            hasMalicious ? "MALICIOUS_VS_CLEAN" : "SUSPICIOUS_VS_CLEAN",
                            adverse,
                            clean,
                            unverified,
                            "Threat-intelligence providers returned conflicting classifications for attachment SHA-256 "
                                    + att.sha256() + " (" + att.filename() + "). Individual verdicts are preserved without score averaging."
                    ));
                }
            }
        }

        return disagreements;
    }

    private static Long computeFreshnessSeconds(
            boolean queried,
            Long remainingTtlSeconds,
            long maxWindowMs,
            String lookupTimestamp,
            String referenceIsoTimestamp,
            boolean stale
    ) {
        if (!queried) {
            return null;
        }
        if (stale) {
            try {
                if (lookupTimestamp != null && referenceIsoTimestamp != null) {
                    long elapsed = Duration.between(Instant.parse(lookupTimestamp), Instant.parse(referenceIsoTimestamp)).getSeconds();
                    if (elapsed > 0) {
                        return Long.valueOf(elapsed);
                    }
                }
            } catch (Exception ignored) {
            }
            return Long.valueOf(maxWindowMs / 1000L);
        }
        if (remainingTtlSeconds == null) {
            return Long.valueOf(0L);
        }
        return Long.valueOf(Math.max(0L, (maxWindowMs / 1000L) - remainingTtlSeconds.longValue()));
    }

    private List<DomainMismatchWarning> evaluateDomainMismatches(AddressInfo from, AddressInfo returnPath, AddressInfo replyTo) {
        List<DomainMismatchWarning> warnings = new ArrayList<>();
        comparePair(warnings, "From vs Return-Path", from, returnPath, "From domain does not match envelope Return-Path domain.");
        comparePair(warnings, "From vs Reply-To", from, replyTo, "Replies are diverted to a different Reply-To domain than the claimed From sender.");
        comparePair(warnings, "Return-Path vs Reply-To", returnPath, replyTo, "Return-Path and Reply-To domains diverge across different organizations.");
        return warnings;
    }

    private void comparePair(List<DomainMismatchWarning> list, String label, AddressInfo a, AddressInfo b, String msg) {
        if (a == null || b == null || !a.present() || !b.present() || a.domain() == null || b.domain() == null) return;
        if (a.domain().equalsIgnoreCase(b.domain())) return;
        if (a.registrableDomain() != null && a.registrableDomain().equalsIgnoreCase(b.registrableDomain())) {
            list.add(new DomainMismatchWarning(label, "INFO",
                    String.format("Subdomain variance (%s vs %s) within the same registrable domain (%s).", a.domain(), b.domain(), a.registrableDomain()),
                    a.domain(), b.domain()));
        } else {
            list.add(new DomainMismatchWarning(label, "HIGH",
                    String.format("%s (%s != %s)", msg, a.domain(), b.domain()), a.domain(), b.domain()));
        }
    }

    private List<IpEntry> collectOrderedIps(List<ReceivedHop> hops) {
        List<IpEntry> ordered = new ArrayList<>();
        for (ReceivedHop hop : hops) {
            for (IpEntry entry : hop.ipAddresses()) {
                if (ordered.isEmpty() || !ordered.get(ordered.size() - 1).ip().equals(entry.ip())) {
                    ordered.add(entry);
                }
            }
        }
        return ordered;
    }

    private String extractGroup(Pattern pattern, String text) {
        Matcher matcher = pattern.matcher(text);
        return matcher.find() ? matcher.group(1).trim() : "—";
    }

    private String extractTimestamp(String rawReceived) {
        int lastSemicolon = rawReceived.lastIndexOf(';');
        return (lastSemicolon >= 0 && lastSemicolon < rawReceived.length() - 1)
                ? rawReceived.substring(lastSemicolon + 1).trim() : "—";
    }
}
