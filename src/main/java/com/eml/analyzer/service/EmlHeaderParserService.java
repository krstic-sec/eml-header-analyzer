package com.eml.analyzer.service;

import com.eml.analyzer.analyzer.AuthenticationAnalyzer;
import com.eml.analyzer.analyzer.RoutingTimelineAnalyzer;
import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DmarcEvaluationResult;
import com.eml.analyzer.model.DnsDmarcRecord;
import com.eml.analyzer.model.DnsSpfRecord;
import com.eml.analyzer.model.DomainMismatchWarning;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.ForensicTimelineEvent;
import com.eml.analyzer.model.HeaderEntry;
import com.eml.analyzer.model.IocGraphData;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.model.RdapDomainInfo;
import com.eml.analyzer.model.ReceivedHop;
import com.eml.analyzer.model.SpamhausResult;
import com.eml.analyzer.model.UrlHausResult;
import com.eml.analyzer.model.VirusTotalResult;
import com.eml.analyzer.security.AnalysisResourceCoordinator;
import com.eml.analyzer.security.AnalysisResourceCoordinator.LookupHandle;
import com.eml.analyzer.util.DomainUtils;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.eml.analyzer.util.IpAddressUtils;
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
 *   <li>Write-once, unmodified byte archival in {@code evidence/CASE-<ID>.eml} ({@code CaseManagementService}).</li>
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
            AnalysisResourceCoordinator resourceCoordinator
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

        String subject = EmailHeaderUtils.findFirstHeader(headers, "Subject");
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
                            () -> fallbackIpEnrichment(ip, LookupStatus.LOOKUP_FAILED, "IP enrichment timed out")
                    )));
                }
            }

            List<LookupHandle<ExtractedLink>> linkHandles = new ArrayList<>(bodyAnalysis.links().size());
            int linkLookupCount = 0;
            for (ExtractedLink link : bodyAnalysis.links()) {
                boolean doQuery = !airGapped
                        && linkLookupCount < AnalysisResourceCoordinator.MAX_LINK_LOOKUPS_PER_ANALYSIS
                        && link.rawUrl() != null;
                if (doQuery) {
                    linkLookupCount++;
                    linkHandles.add(register(allHandles, resourceCoordinator.submitLookup(
                            () -> withUrlHaus(link, urlHausService.checkUrl(link.rawUrl(), false)),
                            () -> withUrlHaus(link, UrlHausResult.skipped("url", LookupStatus.RATE_LIMITED, "Lookup executor saturated")),
                            () -> withUrlHaus(link, UrlHausResult.skipped("url", LookupStatus.LOOKUP_FAILED, "URLhaus lookup timed out"))
                    )));
                } else {
                    LookupStatus skipSt = airGapped ? LookupStatus.AIR_GAPPED : LookupStatus.NOT_APPLICABLE;
                    linkHandles.add(LookupHandle.completed(
                            withUrlHaus(link, UrlHausResult.skipped("url", skipSt, "Skipped"))));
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
                                    VirusTotalResult.skipped("file", att.sha256(), LookupStatus.LOOKUP_FAILED, "Attachment enrichment timed out"),
                                    UrlHausResult.skipped("payload", LookupStatus.LOOKUP_FAILED, "Attachment enrichment timed out")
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
        AuthResults authResults = new AuthResults(
                mtaAuthResults.spf(),
                mtaAuthResults.dkim(),
                mtaAuthResults.dmarc(),
                mtaAuthResults.rawAuthenticationHeaders(),
                dmarcEval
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

        // 5. Standardized Findings, Evidence Correlation & Explainable Risk Assessment
        RiskScoringService.ScoringOutput scoring = riskScoringService.evaluate(
                headers, from, returnPath, replyTo, domainWarnings, authResults, dkimVerifications, arcValidation,
                liveDns, rdapChecks, receivedHops, enrichedLinks, bodyAnalysis.trackingPixels(), bodyAnalysis.qrCodeFindings(),
                enrichedAttachments, bodyAnalysis.multipartMismatch(), bodyAnalysis.multipartSimilarity(),
                bodyAnalysis.htmlFindings(), fakeReplyThread, airGapped, analyzedAt
        );

        // 6. Forensic Timeline & IOC Relationship Graph
        List<ForensicTimelineEvent> timeline = routingTimelineAnalyzer.buildTimeline(date, receivedHops, rdapChecks, analyzedAt, airGapped);
        IocGraphData iocGraph = routingTimelineAnalyzer.buildIocRelationshipGraph(
                effectiveSource, scoring.riskAssessment().riskScore(), from, returnPath, replyTo,
                hasDomainMismatch, receivedHops, enrichedLinks, enrichedAttachments
        );

        long processingTimeMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);
        String caseId = "CASE-" + sha256.substring(0, 12).toUpperCase();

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
                headers, split.rawHeaderLines(), "", "", "", ""
        );

        String markdown = exportService.generateMarkdown(draft);
        String stix = exportService.generateStix21Bundle(draft);
        String yara = exportService.generateYaraRule(draft);
        String postfix = exportService.generatePostfixRules(draft);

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
                draft.allHeaders(), draft.rawHeaderLines(), markdown, stix, yara, postfix
        );

        // Persist original untouched evidence bytes separately from case metadata and derived report snapshots
        if (caseManagementService != null) {
            caseManagementService.createOrUpdateFromAnalysis(finalized, artifact);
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
                () -> new RdapDomainInfo(sourceField, domain, true, false, LookupStatus.LOOKUP_FAILED, null, null, false, null, nowIso, "RDAP lookup timed out")
        ));
    }

    private static LiveDnsReport fallbackDnsReport(String fromDomain, String reason) {
        return new LiveDnsReport(
                false,
                fromDomain,
                new DnsSpfRecord(fromDomain, false, null, null, "WARN", reason),
                new DnsDmarcRecord(fromDomain != null ? "_dmarc." + fromDomain : null, false, null, "none", null, null, null, "WARN", reason),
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
                "SKIPPED",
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
                link.deceptiveMismatch(), link.punycodeHost(), link.decodedHost(), link.sourcePart(), link.note(), uh
        );
    }

    private static AttachmentInfo withAttachmentIntel(AttachmentInfo att, VirusTotalResult vt, UrlHausResult uh) {
        return new AttachmentInfo(
                att.filename(), att.contentType(), att.sizeBytes(), att.sha256(),
                att.suspicious(), att.rtloDetected(), att.doubleExtension(),
                att.encryptedZip(), att.zipBombDetected(), att.riskNote(), vt, uh
        );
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
