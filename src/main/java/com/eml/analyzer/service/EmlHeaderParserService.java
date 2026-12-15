package com.eml.analyzer.service;

import com.eml.analyzer.analyzer.AuthenticationAnalyzer;
import com.eml.analyzer.analyzer.RoutingTimelineAnalyzer;
import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.CaseRecord;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DomainMismatchWarning;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.ForensicTimelineEvent;
import com.eml.analyzer.model.HeaderEntry;
import com.eml.analyzer.model.IocGraphData;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.model.RdapDomainInfo;
import com.eml.analyzer.model.ReceivedHop;
import com.eml.analyzer.model.UrlHausResult;
import com.eml.analyzer.model.VirusTotalResult;
import com.eml.analyzer.util.DomainUtils;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.eml.analyzer.util.IpAddressUtils;
import jakarta.annotation.PreDestroy;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Core Analysis Orchestrator coordinating header extraction, analyzers,
 * parallel threat intelligence enrichment, evidence correlation, explainable scoring,
 * forensic timeline construction, IOC graph generation, local case persistence, and exports.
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
    private final ExecutorService lookupExecutor = Executors.newFixedThreadPool(12);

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
    }

    @PreDestroy
    public void shutdown() {
        lookupExecutor.shutdownNow();
    }

    public AnalysisResult analyze(String rawInput, String sourceName) {
        return analyze(rawInput, sourceName, false);
    }

    public AnalysisResult analyze(String rawInput, String sourceName, boolean airGapped) {
        long startNanos = System.nanoTime();

        if (rawInput == null || rawInput.isBlank()) {
            throw new IllegalArgumentException("Input headers or .eml content cannot be empty.");
        }

        EmailHeaderUtils.SplitEml split = EmailHeaderUtils.splitAndExtract(rawInput);
        List<HeaderEntry> headers = split.headers();
        if (headers.isEmpty()) {
            throw new IllegalArgumentException("No valid RFC 5322 email headers found in input.");
        }

        String sha256 = EmailHeaderUtils.sha256Hex(rawInput);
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
        List<String> dkimSignatures = EmailHeaderUtils.findAllHeaders(headers, "DKIM-Signature");

        // 1. Local static analysis (always runs regardless of Air-Gapped mode)
        BodyAndAttachmentParserService.BodyAnalysis bodyAnalysis = bodyParserService.parse(headers, split.rawBody());
        AuthResults authResults = authAnalyzer.parseMtaAuthenticationResults(headers);
        ArcValidationResult arcValidation = authAnalyzer.inspectArcChain(headers);

        // 2. Parallel external enrichments (skipped cleanly when airGapped == true)
        CompletableFuture<LiveDnsReport> dnsFuture = CompletableFuture.supplyAsync(
                () -> dnsForensicsService.performLiveChecks(from.domain(), dkimSignatures, airGapped), lookupExecutor);

        List<CompletableFuture<RdapDomainInfo>> rdapFutures = new ArrayList<>();
        Set<String> rdapRoots = new LinkedHashSet<>();
        if (from.present() && from.registrableDomain() != null && rdapRoots.add(from.registrableDomain())) {
            rdapFutures.add(CompletableFuture.supplyAsync(() -> rdapService.lookupDomain("From", from.domain(), airGapped), lookupExecutor));
        }
        if (replyTo.present() && replyTo.registrableDomain() != null && rdapRoots.add(replyTo.registrableDomain())) {
            rdapFutures.add(CompletableFuture.supplyAsync(() -> rdapService.lookupDomain("Reply-To", replyTo.domain(), airGapped), lookupExecutor));
        }

        List<HeaderEntry> chronologicalReceived = new ArrayList<>(rawReceivedEntries);
        Collections.reverse(chronologicalReceived);

        Map<String, IpEntry> uniqueIpEntries = new LinkedHashMap<>();
        List<List<IpEntry>> hopIpLists = new ArrayList<>();
        for (HeaderEntry entry : chronologicalReceived) {
            List<IpEntry> ips = IpAddressUtils.extractIps(entry.value());
            hopIpLists.add(ips);
            for (IpEntry ip : ips) uniqueIpEntries.putIfAbsent(ip.ip(), ip);
        }

        Map<String, CompletableFuture<IpEnrichment>> ipFutures = new LinkedHashMap<>();
        for (IpEntry ip : uniqueIpEntries.values()) {
            ipFutures.put(ip.ip(), CompletableFuture.supplyAsync(() -> ipEnrichmentService.enrich(ip, airGapped), lookupExecutor));
        }

        List<CompletableFuture<ExtractedLink>> linkFutures = new ArrayList<>();
        int linkLookupCount = 0;
        for (ExtractedLink link : bodyAnalysis.links()) {
            boolean doQuery = !airGapped && linkLookupCount < 10 && link.rawUrl() != null;
            if (doQuery) linkLookupCount++;
            linkFutures.add(CompletableFuture.supplyAsync(() -> {
                UrlHausResult uh = doQuery
                        ? urlHausService.checkUrl(link.rawUrl(), false)
                        : UrlHausResult.skipped("url", airGapped ? LookupStatus.AIR_GAPPED : LookupStatus.NOT_APPLICABLE, "Skipped");
                return new ExtractedLink(
                        link.rawUrl(), link.defangedUrl(), link.displayText(), link.targetHost(), link.displayHost(),
                        link.deceptiveMismatch(), link.punycodeHost(), link.decodedHost(), link.sourcePart(), link.note(), uh
                );
            }, lookupExecutor));
        }

        List<CompletableFuture<AttachmentInfo>> attFutures = new ArrayList<>();
        for (AttachmentInfo att : bodyAnalysis.attachments()) {
            attFutures.add(CompletableFuture.supplyAsync(() -> {
                VirusTotalResult vt = virusTotalService.checkFileHash(att.sha256(), airGapped);
                UrlHausResult uh = urlHausService.checkPayloadHash(att.sha256(), airGapped);
                return new AttachmentInfo(
                        att.filename(), att.contentType(), att.sizeBytes(), att.sha256(),
                        att.suspicious(), att.rtloDetected(), att.doubleExtension(),
                        att.encryptedZip(), att.zipBombDetected(), att.riskNote(), vt, uh
                );
            }, lookupExecutor));
        }

        LiveDnsReport liveDns = dnsFuture.join();
        List<RdapDomainInfo> rdapChecks = rdapFutures.stream().map(CompletableFuture::join).toList();
        Map<String, IpEnrichment> enrichedIps = new LinkedHashMap<>();
        for (Map.Entry<String, CompletableFuture<IpEnrichment>> e : ipFutures.entrySet()) {
            enrichedIps.put(e.getKey(), e.getValue().join());
        }
        List<ExtractedLink> enrichedLinks = linkFutures.stream().map(CompletableFuture::join).toList();
        List<AttachmentInfo> enrichedAttachments = attFutures.stream().map(CompletableFuture::join).toList();

        // 3. Independent cryptographic DKIM signature verification (using fetched public keys when online)
        List<DkimVerificationResult> dkimVerifications = authAnalyzer.verifyDkimSignatures(
                headers, split.rawHeaderLines(), split.rawBody(), liveDns.dkimKeys(), airGapped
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
        String effectiveSource = (sourceName == null || sourceName.isBlank()) ? "raw-headers.eml" : sourceName;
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

        // Persist lightweight case metadata locally (never stores raw email body)
        if (caseManagementService != null) {
            caseManagementService.createOrUpdateFromAnalysis(finalized);
        }
        return finalized;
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
