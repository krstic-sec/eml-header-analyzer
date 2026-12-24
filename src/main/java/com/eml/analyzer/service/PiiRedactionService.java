package com.eml.analyzer.service;

import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AuthProtocolStatus;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.AuthenticationLayerSummary;
import com.eml.analyzer.model.AuthenticationLayerSummary.MtaReportedLayer;
import com.eml.analyzer.model.CoverageCheckItem;
import com.eml.analyzer.model.DmarcEvaluationResult;
import com.eml.analyzer.model.LookupProvenance;
import com.eml.analyzer.model.ProviderDisagreement;
import com.eml.analyzer.model.EvidenceCorrelation;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.model.ForensicTimelineEvent;
import com.eml.analyzer.model.HeaderEntry;
import com.eml.analyzer.model.IocGraphData;
import com.eml.analyzer.model.IocGraphData.GraphEdge;
import com.eml.analyzer.model.IocGraphData.GraphNode;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.ReceivedHop;
import com.eml.analyzer.model.RiskAssessment;
import com.eml.analyzer.model.RiskAssessment.ScoreContribution;
import com.eml.analyzer.model.SpamhausResult;
import com.eml.analyzer.model.VirusTotalResult;
import com.eml.analyzer.util.IpAddressUtils;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Operational PII & Internal Infrastructure Redaction Engine.
 * Masks recipient addresses (Delivered-To, To, Cc, Bcc, Received 'for <...>') with [REDACTED_RECIPIENT@domain.tld],
 * RFC1918/private IP addresses with [INTERNAL_IP], and local recipient mail server hostnames with [INTERNAL_HOST]
 * while preserving external attacker indicators (From, Return-Path, Reply-To, external relay IPs, phishing URLs, hashes).
 */
@Service
public class PiiRedactionService {

    public static final String REDACTED_RECIPIENT = "[REDACTED_RECIPIENT@domain.tld]";
    public static final String REDACTED_INTERNAL_IP = "[INTERNAL_IP]";
    public static final String REDACTED_INTERNAL_HOST = "[INTERNAL_HOST]";

    private static final Set<String> RECIPIENT_HEADER_NAMES = Set.of(
            "delivered-to", "to", "cc", "bcc", "x-original-to", "envelope-to",
            "x-delivered-to", "resent-to", "resent-cc"
    );

    private static final Set<String> PUBLIC_TRANSIT_DOMAINS = Set.of(
            "google.com", "gmail.com", "googlemail.com", "outlook.com", "office365.com",
            "microsoft.com", "yahoodns.net", "yahoo.com", "icloud.com", "me.com",
            "protonmail.ch", "proton.me", "outbound-relay.org", "cloudflare.com",
            "amazonses.com", "sendgrid.net", "mailgun.org"
    );

    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "(?i)([a-z0-9._%+-]+@([a-z0-9.-]+\\.[a-z]{2,}))"
    );
    private static final Pattern RECEIVED_FOR_ANGLE = Pattern.compile(
            "(?i)(\\bfor\\s*<)\\s*([a-z0-9._%+-]+@([a-z0-9.-]+\\.[a-z]{2,}))\\s*(>)"
    );
    private static final Pattern RECEIVED_FOR_BARE = Pattern.compile(
            "(?i)(\\bfor\\s+)([a-z0-9._%+-]+@([a-z0-9.-]+\\.[a-z]{2,}))\\b"
    );
    private static final Pattern IPV4_TOKEN = Pattern.compile(
            "(?<![0-9A-Za-z._/-])((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3})(?![0-9A-Za-z._-])"
    );
    private static final Pattern HOSTNAME_TOKEN = Pattern.compile(
            "(?<![A-Za-z0-9_@-])([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)(?![A-Za-z0-9_-])"
    );
    private static final Pattern LOCAL_SUFFIX_HOST = Pattern.compile(
            "(?i)(?<![A-Za-z0-9_@-])(?:[a-z0-9-]+\\.)+(?:local|internal|lan|corp|intranet|home\\.arpa)(?![A-Za-z0-9_-])"
    );
    private static final Pattern HEADER_NAME_PREFIX = Pattern.compile("^([A-Za-z0-9-]+):(.*)$");

    private final ReportExportService exportService;

    public PiiRedactionService(ReportExportService exportService) {
        this.exportService = exportService;
    }

    public record PiiContext(
            List<String> recipientEmails,
            Set<String> recipientDomains,
            List<String> internalIps,
            List<String> internalHosts
    ) {}

    public AnalysisResult redact(AnalysisResult r) {
        if (r == null || r.piiRedacted()) {
            return r;
        }

        PiiContext ctx = buildContext(r);

        String redactedTo = r.to() != null ? redactRecipientHeaderValue(r.to(), ctx) : null;
        String redactedSubject = redactText(r.subject(), ctx);
        String redactedVerdict = redactText(r.socVerdict(), ctx);

        RiskAssessment ra = r.riskAssessment();
        RiskAssessment redactedRa = null;
        if (ra != null) {
            List<ScoreContribution> bds = new ArrayList<>();
            if (ra.scoreBreakdown() != null) {
                for (ScoreContribution sc : ra.scoreBreakdown()) {
                    List<String> relIds = sc.relatedFindingIds() != null
                            ? sc.relatedFindingIds().stream().map(id -> redactText(id, ctx)).toList()
                            : List.of();
                    bds.add(new ScoreContribution(
                            redactText(sc.findingId(), ctx),
                            sc.category(),
                            sc.severity(),
                            redactText(sc.title(), ctx),
                            sc.rawWeight(),
                            sc.appliedWeight(),
                            sc.diminishingFactor(),
                            sc.duplicateSuppressed(),
                            redactText(sc.duplicateOfFindingId(), ctx),
                            relIds,
                            redactText(sc.adjustmentNote(), ctx)
                    ));
                }
            }
            List<String> drivers = ra.primaryScoreDrivers() != null
                    ? ra.primaryScoreDrivers().stream().map(d -> redactText(d, ctx)).toList()
                    : List.of();
            List<CoverageCheckItem> covChecks = new ArrayList<>();
            if (ra.coverageChecks() != null) {
                for (CoverageCheckItem ci : ra.coverageChecks()) {
                    covChecks.add(new CoverageCheckItem(
                            ci.areaId(), ci.areaName(), ci.state(), ci.weight(), redactText(ci.detail(), ctx)
                    ));
                }
            }
            List<String> inc = ra.incompleteChecks() != null
                    ? ra.incompleteChecks().stream().map(s -> redactText(s, ctx)).toList()
                    : List.of();
            List<String> hints = ra.assessmentImprovementHints() != null
                    ? ra.assessmentImprovementHints().stream().map(s -> redactText(s, ctx)).toList()
                    : List.of();
            redactedRa = new RiskAssessment(
                    ra.riskScore(),
                    ra.riskLevel(),
                    ra.confidence(),
                    ra.confidenceScore(),
                    redactText(ra.confidenceRationale(), ctx),
                    ra.automatedVerdict(),
                    redactText(ra.executiveSummary(), ctx),
                    ra.initialCategoryScores(),
                    ra.categoryScores(),
                    bds,
                    ra.correlationBonus(),
                    ra.suppressedDuplicateCount(),
                    ra.verdictThresholds(),
                    drivers,
                    ra.coverage(),
                    ra.coverageScore(),
                    ra.completedChecks(),
                    ra.totalIntendedChecks(),
                    redactText(ra.coverageRationale(), ctx),
                    covChecks,
                    inc,
                    hints,
                    ra.metricDefinitions()
            );
        }

        List<Finding> redactedFindings = new ArrayList<>();
        if (r.findings() != null) {
            for (Finding f : r.findings()) {
                Map<String, String> ev = new LinkedHashMap<>();
                if (f.evidence() != null) {
                    f.evidence().forEach((k, v) -> ev.put(k, redactText(v, ctx)));
                }
                List<String> rel = f.relatedIndicators() != null
                        ? f.relatedIndicators().stream().map(x -> redactText(x, ctx)).toList()
                        : List.of();
                List<String> relIds = f.relatedFindingIds() != null
                        ? f.relatedFindingIds().stream().map(x -> redactText(x, ctx)).toList()
                        : List.of();
                redactedFindings.add(new Finding(
                        redactText(f.id(), ctx),
                        f.category(),
                        f.severity(),
                        redactText(f.title(), ctx),
                        redactText(f.description(), ctx),
                        ev,
                        f.confidence(),
                        f.source(),
                        f.timestamp(),
                        redactText(f.recommendation(), ctx),
                        rel,
                        f.mitreTechniques(),
                        f.baseWeight(),
                        f.matchedLines(),
                        f.duplicateSuppressed(),
                        redactText(f.duplicateOfFindingId(), ctx),
                        redactText(f.deduplicationReason(), ctx),
                        relIds,
                        f.correlationIds()
                ));
            }
        }

        List<EvidenceCorrelation> redactedCorrs = new ArrayList<>();
        if (r.correlations() != null) {
            for (EvidenceCorrelation c : r.correlations()) {
                List<String> fids = c.findingIds() != null
                        ? c.findingIds().stream().map(id -> redactText(id, ctx)).toList()
                        : List.of();
                List<String> sharedIocs = c.sharedIocs() != null
                        ? c.sharedIocs().stream().map(ioc -> redactText(ioc, ctx)).toList()
                        : List.of();
                List<String> supEv = c.supportingEvidence() != null
                        ? c.supportingEvidence().stream().map(se -> redactText(se, ctx)).toList()
                        : List.of();
                redactedCorrs.add(new EvidenceCorrelation(
                        c.correlationId(),
                        c.correlationGroup(),
                        c.patternName(),
                        c.severity(),
                        c.independentSignalCount(),
                        fids,
                        c.categoriesInvolved(),
                        sharedIocs,
                        supEv,
                        redactText(c.analystExplanation(), ctx),
                        redactText(c.confidenceNote(), ctx)
                ));
            }
        }

        List<ForensicTimelineEvent> redactedTimeline = new ArrayList<>();
        if (r.timeline() != null) {
            for (ForensicTimelineEvent ev : r.timeline()) {
                redactedTimeline.add(new ForensicTimelineEvent(
                        ev.sequence(),
                        ev.timeCategory(),
                        ev.timestamp(),
                        redactText(ev.actor(), ctx),
                        redactText(ev.summary(), ctx),
                        ev.deltaSeconds(),
                        ev.anomaly(),
                        redactText(ev.note(), ctx)
                ));
            }
        }

        List<ReceivedHop> redactedHops = new ArrayList<>();
        if (r.receivedHops() != null) {
            for (ReceivedHop hop : r.receivedHops()) {
                List<IpEntry> ips = hop.ipAddresses() != null
                        ? hop.ipAddresses().stream().map(this::redactIpEntry).toList()
                        : List.of();
                List<IpEnrichment> enriched = hop.enrichedIps() != null
                        ? hop.enrichedIps().stream().map(ip -> redactIpEnrichment(ip, ctx)).toList()
                        : List.of();
                redactedHops.add(new ReceivedHop(
                        hop.hopNumber(),
                        redactText(hop.fromHost(), ctx),
                        redactText(hop.byHost(), ctx),
                        hop.timestamp(),
                        hop.delaySeconds(),
                        hop.clockSkewDetected(),
                        ips,
                        enriched,
                        redactText(hop.rawHeader(), ctx),
                        hop.startLine(),
                        hop.endLine()
                ));
            }
        }

        List<IpEntry> redactedOrderedIps = new ArrayList<>();
        if (r.orderedIpAddresses() != null) {
            for (IpEntry ip : r.orderedIpAddresses()) {
                IpEntry red = redactIpEntry(ip);
                if (redactedOrderedIps.isEmpty() || !redactedOrderedIps.get(redactedOrderedIps.size() - 1).ip().equals(red.ip())) {
                    redactedOrderedIps.add(red);
                }
            }
        }

        AuthResults auth = r.authenticationResults();
        DmarcEvaluationResult dmarcEval = auth != null ? auth.dmarcEvaluation() : null;
        DmarcEvaluationResult redactedDmarcEval = dmarcEval == null ? null : new DmarcEvaluationResult(
                dmarcEval.fromDomain(),
                dmarcEval.fromOrganizationalDomain(),
                dmarcEval.policyDiscoveryStatus(),
                dmarcEval.publishedPolicy(),
                dmarcEval.effectivePolicy(),
                dmarcEval.aspfMode(),
                dmarcEval.adkimMode(),
                dmarcEval.spfIdentityDomain(),
                dmarcEval.spfAuthStatus(),
                redactText(dmarcEval.spfAuthSource(), ctx),
                dmarcEval.spfAuthenticated(),
                dmarcEval.spfAligned(),
                dmarcEval.spfDmarcPass(),
                dmarcEval.authenticatedDkimDomains(),
                dmarcEval.dkimAuthSource(),
                dmarcEval.dkimAuthenticated(),
                dmarcEval.dkimAligned(),
                dmarcEval.dkimDmarcPass(),
                dmarcEval.evaluationResult(),
                redactText(dmarcEval.explanation(), ctx)
        );
        AuthenticationLayerSummary ls = auth != null ? auth.layerSummary() : null;
        AuthenticationLayerSummary redactedLs = null;
        if (ls != null) {
            MtaReportedLayer mta = ls.mtaReported();
            MtaReportedLayer redactedMta = mta == null ? null : new MtaReportedLayer(
                    mta.headerPresent(),
                    redactText(mta.trustedAuthServId(), ctx),
                    mta.spf(), mta.dkim(), mta.dmarc(), mta.arc(),
                    redactText(mta.note(), ctx)
            );
            redactedLs = new AuthenticationLayerSummary(redactedMta, ls.independentVerification(), ls.currentDns());
        }
        AuthResults redactedAuth = auth == null ? null : new AuthResults(
                redactAuthProto(auth.spf(), ctx),
                redactAuthProto(auth.dkim(), ctx),
                redactAuthProto(auth.dmarc(), ctx),
                auth.rawAuthenticationHeaders() != null
                        ? auth.rawAuthenticationHeaders().stream().map(h -> redactText(h, ctx)).toList()
                        : List.of(),
                redactedDmarcEval,
                redactedLs
        );

        ArcValidationResult arc = r.arcValidation();
        ArcValidationResult redactedArc = arc == null ? null : new ArcValidationResult(
                arc.present(),
                arc.instanceCount(),
                arc.chainValidationStatus(),
                arc.sealStatuses() != null ? arc.sealStatuses().stream().map(s -> redactText(s, ctx)).toList() : List.of(),
                redactText(arc.note(), ctx),
                arc.verificationLevel(),
                arc.cryptographicallyVerified()
        );

        IocGraphData redactedGraph = redactGraph(r.iocGraph(), ctx);

        List<HeaderEntry> redactedHeaders = new ArrayList<>();
        if (r.allHeaders() != null) {
            for (HeaderEntry h : r.allHeaders()) {
                String nameLower = h.name() != null ? h.name().toLowerCase(Locale.ROOT) : "";
                String val = RECIPIENT_HEADER_NAMES.contains(nameLower)
                        ? redactRecipientHeaderValue(h.value(), ctx)
                        : redactText(h.value(), ctx);
                redactedHeaders.add(new HeaderEntry(h.name(), val, h.startLine(), h.endLine()));
            }
        }

        List<String> redactedRawLines = redactRawHeaderLines(r.rawHeaderLines(), ctx);
        String redactedHtmlPreview = redactText(r.htmlBodyPreview(), ctx);

        List<LookupProvenance> redactedLookups = new ArrayList<>();
        if (r.externalLookups() != null) {
            for (LookupProvenance lp : r.externalLookups()) {
                Map<String, String> meta = new LinkedHashMap<>();
                if (lp.sourceMetadata() != null) {
                    lp.sourceMetadata().forEach((k, v) -> meta.put(k, redactText(v, ctx)));
                }
                redactedLookups.add(new LookupProvenance(
                        lp.lookupType(),
                        lp.iocType(),
                        redactText(lp.queriedValue(), ctx),
                        lp.dataSource(),
                        lp.lookupTimestamp(),
                        lp.resultState(),
                        lp.standardizedVerdict(),
                        redactText(lp.returnedResult(), ctx),
                        lp.providerScore(),
                        lp.freshnessSeconds(),
                        lp.ttlSeconds(),
                        redactText(lp.failureDetail(), ctx),
                        lp.cached(),
                        lp.stale(),
                        meta
                ));
            }
        }

        List<ProviderDisagreement> redactedDisagreements = new ArrayList<>();
        if (r.intelDisagreements() != null) {
            for (ProviderDisagreement pd : r.intelDisagreements()) {
                redactedDisagreements.add(new ProviderDisagreement(
                        pd.iocType(),
                        redactText(pd.iocValue(), ctx),
                        pd.conflictType(),
                        pd.adverseProviderSummaries().stream().map(s -> redactText(s, ctx)).toList(),
                        pd.cleanProviderSummaries().stream().map(s -> redactText(s, ctx)).toList(),
                        pd.unverifiedOrUnknownSummaries().stream().map(s -> redactText(s, ctx)).toList(),
                        redactText(pd.analyticalGuidance(), ctx)
                ));
            }
        }

        AnalysisResult draft = new AnalysisResult(
                r.caseId(), r.sourceName(), r.sha256(), r.analyzedAt(), r.processingTimeMs(), r.airGapped(), true,
                redactedSubject, redactedTo, r.date(), r.messageId(), r.xMailer(),
                r.from(), r.returnPath(), r.replyTo(), r.hasDomainMismatch(), r.domainWarnings(),
                redactedRa, r.riskScore(), r.riskLevel(),
                r.categoryScores(), redactedVerdict,
                r.mitreTechniques(), redactedFindings, redactedCorrs,
                redactedTimeline, redactedGraph, redactedHops, redactedOrderedIps,
                redactedAuth, r.dkimVerifications(), redactedArc,
                r.liveDns(), r.rdapChecks(), r.extractedLinks(), r.trackingPixels(), r.qrCodeFindings(),
                r.attachments(), r.mimeTree(), r.multipartMismatch(),
                r.multipartSimilarity(), r.htmlFindings(), redactedHtmlPreview,
                r.fakeReplyThread(), r.vtEnabled(), r.abuseIpDbEnabled(),
                redactedHeaders, redactedRawLines, "", "", "", "", redactedLookups,
                r.evidenceId(), r.evidenceIntegrity(), redactedDisagreements
        );

        String markdown = exportService.generateMarkdown(draft);
        String stix = exportService.generateStix21Bundle(draft);
        String yara = exportService.generateYaraRule(draft);
        String postfix = exportService.generatePostfixRules(draft);

        return new AnalysisResult(
                draft.caseId(), draft.sourceName(), draft.sha256(), draft.analyzedAt(), draft.processingTimeMs(),
                draft.airGapped(), true,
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
                draft.evidenceId(), draft.evidenceIntegrity(), draft.intelDisagreements()
        );
    }

    public PiiContext buildContext(AnalysisResult r) {
        Set<String> recipientEmails = new LinkedHashSet<>();
        Set<String> recipientDomains = new LinkedHashSet<>();
        Set<String> internalIps = new LinkedHashSet<>();
        Set<String> internalHosts = new LinkedHashSet<>();

        collectEmails(r.to(), recipientEmails, recipientDomains);
        if (r.allHeaders() != null) {
            for (HeaderEntry h : r.allHeaders()) {
                if (h.name() == null || h.value() == null) continue;
                String lower = h.name().toLowerCase(Locale.ROOT);
                if (RECIPIENT_HEADER_NAMES.contains(lower)) {
                    collectEmails(h.value(), recipientEmails, recipientDomains);
                } else if ("received".equals(lower)) {
                    collectReceivedForEmails(h.value(), recipientEmails, recipientDomains);
                }
            }
        }

        if (r.orderedIpAddresses() != null) {
            for (IpEntry ip : r.orderedIpAddresses()) {
                if (ip.internal()) internalIps.add(ip.ip());
            }
        }

        List<ReceivedHop> hops = r.receivedHops() != null ? r.receivedHops() : List.of();
        for (int i = 0; i < hops.size(); i++) {
            ReceivedHop hop = hops.get(i);
            collectReceivedForEmails(hop.rawHeader(), recipientEmails, recipientDomains);

            boolean hasInternalIp = false;
            if (hop.ipAddresses() != null) {
                for (IpEntry ip : hop.ipAddresses()) {
                    if (ip.internal()) {
                        hasInternalIp = true;
                        internalIps.add(ip.ip());
                    }
                }
            }
            if (hop.enrichedIps() != null) {
                for (IpEnrichment ip : hop.enrichedIps()) {
                    if (ip.internal()) {
                        hasInternalIp = true;
                        internalIps.add(ip.ip());
                        collectCandidateHosts(ip.ptrRecord(), internalHosts, false, recipientDomains);
                    }
                }
            }

            if (hasInternalIp) {
                collectCandidateHosts(hop.fromHost(), internalHosts, false, recipientDomains);
                collectCandidateHosts(hop.byHost(), internalHosts, false, recipientDomains);
            }
            if (i == hops.size() - 1) {
                // Final delivery hop receiving server belongs to the recipient's infrastructure
                collectCandidateHosts(hop.byHost(), internalHosts, false, recipientDomains);
            }
            // Any hop host under a recipient corporate subdomain (e.g., gw-inbound.kompanija.rs, mx01.company.rs)
            collectCandidateHosts(hop.fromHost(), internalHosts, true, recipientDomains);
            collectCandidateHosts(hop.byHost(), internalHosts, true, recipientDomains);
        }

        // Receiving MTA serv-id in Authentication-Results
        if (r.allHeaders() != null) {
            for (HeaderEntry h : r.allHeaders()) {
                if ("authentication-results".equalsIgnoreCase(h.name()) && h.value() != null) {
                    int semi = h.value().indexOf(';');
                    String servId = (semi > 0 ? h.value().substring(0, semi) : h.value()).trim();
                    collectCandidateHosts(servId, internalHosts, false, recipientDomains);
                }
            }
        }

        List<String> sortedEmails = new ArrayList<>(recipientEmails);
        sortedEmails.sort(Comparator.comparingInt(String::length).reversed());

        List<String> sortedIps = new ArrayList<>(internalIps);
        sortedIps.sort(Comparator.comparingInt(String::length).reversed());

        List<String> sortedHosts = new ArrayList<>(internalHosts);
        sortedHosts.sort(Comparator.comparingInt(String::length).reversed());

        return new PiiContext(sortedEmails, recipientDomains, sortedIps, sortedHosts);
    }

    public String redactText(String text, PiiContext ctx) {
        if (text == null || text.isEmpty()) return text;
        String out = text;

        // 1. Received 'for <...>' and 'for user@domain' clauses
        out = RECEIVED_FOR_ANGLE.matcher(out).replaceAll("$1" + Matcher.quoteReplacement(REDACTED_RECIPIENT) + "$4");
        out = RECEIVED_FOR_BARE.matcher(out).replaceAll("$1" + Matcher.quoteReplacement(REDACTED_RECIPIENT));

        // 2. Known recipient email addresses anywhere in the text
        for (String email : ctx.recipientEmails()) {
            Pattern p = Pattern.compile("(?i)(?<![A-Za-z0-9._%+-])" + Pattern.quote(email) + "(?![A-Za-z0-9._%+-])");
            out = p.matcher(out).replaceAll(Matcher.quoteReplacement(REDACTED_RECIPIENT));
        }

        // 3. RFC1918 / loopback / link-local IPv4 addresses
        Matcher ipMatcher = IPV4_TOKEN.matcher(out);
        StringBuilder sb = new StringBuilder();
        while (ipMatcher.find()) {
            String candidate = ipMatcher.group(1);
            if (IpAddressUtils.isInternalIpv4(candidate) || ctx.internalIps().contains(candidate)) {
                ipMatcher.appendReplacement(sb, Matcher.quoteReplacement(REDACTED_INTERNAL_IP));
            } else {
                ipMatcher.appendReplacement(sb, Matcher.quoteReplacement(candidate));
            }
        }
        ipMatcher.appendTail(sb);
        out = sb.toString();

        // Known internal IPv6 addresses
        for (String ip : ctx.internalIps()) {
            if (ip.contains(":")) {
                out = out.replace(ip, REDACTED_INTERNAL_IP);
            }
        }

        // 4. Local recipient mail server hostnames (never matching email domains after '@')
        for (String host : ctx.internalHosts()) {
            Pattern hp = Pattern.compile("(?i)(?<![A-Za-z0-9_@-])" + Pattern.quote(host) + "(?![A-Za-z0-9_-])");
            out = hp.matcher(out).replaceAll(Matcher.quoteReplacement(REDACTED_INTERNAL_HOST));
        }

        // 5. Generic internal suffixes (.local, .internal, .lan, .corp, .intranet)
        out = LOCAL_SUFFIX_HOST.matcher(out).replaceAll(Matcher.quoteReplacement(REDACTED_INTERNAL_HOST));
        return out;
    }

    private String redactRecipientHeaderValue(String value, PiiContext ctx) {
        if (value == null || value.isEmpty()) return value;
        String maskedEmails = EMAIL_PATTERN.matcher(value).replaceAll(Matcher.quoteReplacement(REDACTED_RECIPIENT));
        return redactText(maskedEmails, ctx);
    }

    private List<String> redactRawHeaderLines(List<String> lines, PiiContext ctx) {
        if (lines == null) return List.of();
        List<String> out = new ArrayList<>(lines.size());
        String currentHeader = "";
        for (String line : lines) {
            if (line == null) {
                out.add(null);
                continue;
            }
            if (!line.isEmpty() && (line.charAt(0) == ' ' || line.charAt(0) == '\t')) {
                if (RECIPIENT_HEADER_NAMES.contains(currentHeader)) {
                    out.add(redactRecipientHeaderValue(line, ctx));
                } else {
                    out.add(redactText(line, ctx));
                }
            } else {
                Matcher m = HEADER_NAME_PREFIX.matcher(line);
                if (m.matches()) {
                    currentHeader = m.group(1).toLowerCase(Locale.ROOT);
                    String prefix = m.group(1) + ":";
                    String rest = m.group(2);
                    if (RECIPIENT_HEADER_NAMES.contains(currentHeader)) {
                        out.add(prefix + redactRecipientHeaderValue(rest, ctx));
                    } else {
                        out.add(prefix + redactText(rest, ctx));
                    }
                } else {
                    currentHeader = "";
                    out.add(redactText(line, ctx));
                }
            }
        }
        return out;
    }

    private IpEntry redactIpEntry(IpEntry ip) {
        if (ip == null) return null;
        if (ip.internal() || IpAddressUtils.isInternalIpv4(ip.ip())) {
            return new IpEntry(REDACTED_INTERNAL_IP, ip.version(), true);
        }
        return ip;
    }

    private IpEnrichment redactIpEnrichment(IpEnrichment ip, PiiContext ctx) {
        if (ip == null) return null;
        if (ip.internal() || IpAddressUtils.isInternalIpv4(ip.ip())) {
            SpamhausResult sh = ip.spamhaus() == null ? null : new SpamhausResult(
                    REDACTED_INTERNAL_IP, ip.spamhaus().checked(), ip.spamhaus().listed(),
                    ip.spamhaus().lookupStatus(), ip.spamhaus().returnCodes(), ip.spamhaus().description()
            );
            VirusTotalResult vt = ip.virusTotal() == null ? null : new VirusTotalResult(
                    ip.virusTotal().enabled(), ip.virusTotal().queried(), ip.virusTotal().found(),
                    ip.virusTotal().lookupStatus(), ip.virusTotal().targetType(), REDACTED_INTERNAL_IP,
                    ip.virusTotal().malicious(), ip.virusTotal().suspicious(), ip.virusTotal().harmless(),
                    ip.virusTotal().undetected(), ip.virusTotal().totalEngines(), ip.virusTotal().reportUrl(), ip.virusTotal().error()
            );
            AbuseIpDbResult ab = ip.abuseIpDb() == null ? null : new AbuseIpDbResult(
                    ip.abuseIpDb().enabled(), ip.abuseIpDb().queried(), ip.abuseIpDb().lookupStatus(),
                    REDACTED_INTERNAL_IP, ip.abuseIpDb().abuseConfidenceScore(), ip.abuseIpDb().totalReports(),
                    ip.abuseIpDb().usageType(), ip.abuseIpDb().isp(), ip.abuseIpDb().countryCode(),
                    ip.abuseIpDb().isTor(), ip.abuseIpDb().reportUrl(), ip.abuseIpDb().error()
            );
            return new IpEnrichment(
                    REDACTED_INTERNAL_IP, ip.version(), true, REDACTED_INTERNAL_HOST,
                    ip.country(), ip.countryCode(), ip.city(), ip.asn(), ip.isp(), ip.cached(), sh, vt, ab,
                    ip.ptrLookupStatus(), redactText(ip.ptrFailureDetail(), ctx),
                    ip.geoLookupStatus(), redactText(ip.geoFailureDetail(), ctx),
                    ip.lookupTimestamp(), ip.cacheTtlSeconds()
            );
        }
        return new IpEnrichment(
                ip.ip(), ip.version(), false, redactText(ip.ptrRecord(), ctx),
                ip.country(), ip.countryCode(), ip.city(), ip.asn(), ip.isp(), ip.cached(),
                ip.spamhaus(), ip.virusTotal(), ip.abuseIpDb(),
                ip.ptrLookupStatus(), redactText(ip.ptrFailureDetail(), ctx),
                ip.geoLookupStatus(), redactText(ip.geoFailureDetail(), ctx),
                ip.lookupTimestamp(), ip.cacheTtlSeconds()
        );
    }

    private AuthProtocolStatus redactAuthProto(AuthProtocolStatus p, PiiContext ctx) {
        if (p == null) return null;
        return new AuthProtocolStatus(
                p.protocol(), p.status(), p.level(), p.passed(),
                redactText(p.details(), ctx),
                redactText(p.sourceHeader(), ctx),
                p.standardizedState(),
                p.provenance()
        );
    }

    private IocGraphData redactGraph(IocGraphData graph, PiiContext ctx) {
        if (graph == null) return null;
        Map<String, String> idRemap = new LinkedHashMap<>();
        Map<String, GraphNode> uniqueNodes = new LinkedHashMap<>();

        if (graph.nodes() != null) {
            for (GraphNode n : graph.nodes()) {
                String newLabel = n.label();
                if ("IP".equalsIgnoreCase(n.type()) && (IpAddressUtils.isInternalIpv4(n.label()) || ctx.internalIps().contains(n.label()))) {
                    newLabel = REDACTED_INTERNAL_IP;
                } else {
                    newLabel = redactText(newLabel, ctx);
                }
                String newId = redactText(n.id(), ctx);
                idRemap.put(n.id(), newId);
                uniqueNodes.putIfAbsent(newId, new GraphNode(newId, n.type(), newLabel, n.severity()));
            }
        }

        List<GraphEdge> edges = new ArrayList<>();
        Set<String> seenEdgeKeys = new LinkedHashSet<>();
        if (graph.edges() != null) {
            for (GraphEdge e : graph.edges()) {
                String from = idRemap.getOrDefault(e.from(), redactText(e.from(), ctx));
                String to = idRemap.getOrDefault(e.to(), redactText(e.to(), ctx));
                String key = from + "->" + to + ":" + e.relation();
                if (seenEdgeKeys.add(key)) {
                    edges.add(new GraphEdge(from, to, e.relation()));
                }
            }
        }
        return new IocGraphData(new ArrayList<>(uniqueNodes.values()), edges);
    }

    private void collectEmails(String text, Set<String> emails, Set<String> domains) {
        if (text == null || text.isBlank()) return;
        Matcher m = EMAIL_PATTERN.matcher(text);
        while (m.find()) {
            emails.add(m.group(1).toLowerCase(Locale.ROOT));
            domains.add(m.group(2).toLowerCase(Locale.ROOT));
        }
    }

    private void collectReceivedForEmails(String text, Set<String> emails, Set<String> domains) {
        if (text == null || text.isBlank()) return;
        Matcher m1 = RECEIVED_FOR_ANGLE.matcher(text);
        while (m1.find()) {
            emails.add(m1.group(2).toLowerCase(Locale.ROOT));
            domains.add(m1.group(3).toLowerCase(Locale.ROOT));
        }
        Matcher m2 = RECEIVED_FOR_BARE.matcher(text);
        while (m2.find()) {
            emails.add(m2.group(2).toLowerCase(Locale.ROOT));
            domains.add(m2.group(3).toLowerCase(Locale.ROOT));
        }
    }

    private void collectCandidateHosts(String text, Set<String> hosts, boolean requireRecipientSubdomain, Set<String> recipientDomains) {
        if (text == null || text.isBlank() || "—".equals(text)) return;
        // Strip bracketed IP literals and angle-bracketed emails first
        String cleaned = text.replaceAll("\\[[^\\]]*\\]", " ").replaceAll("<[^>]*>", " ");
        Matcher m = HOSTNAME_TOKEN.matcher(cleaned);
        while (m.find()) {
            String host = m.group(1).toLowerCase(Locale.ROOT);
            if (IPV4_TOKEN.matcher(host).matches()) continue;
            if (isPublicTransitHost(host)) continue;

            if (requireRecipientSubdomain) {
                for (String recDom : recipientDomains) {
                    if (!isPublicTransitHost(recDom) && host.endsWith("." + recDom)) {
                        hosts.add(host);
                        break;
                    }
                }
            } else {
                // Avoid adding a bare corporate domain itself (e.g. company.rs) if it has no server label,
                // unless it ends with .local / .internal / .lan / .corp
                boolean isLocalTld = host.endsWith(".local") || host.endsWith(".internal")
                        || host.endsWith(".lan") || host.endsWith(".corp") || host.endsWith(".intranet");
                boolean matchesBareRecipientDomain = recipientDomains.contains(host);
                if (!matchesBareRecipientDomain || isLocalTld) {
                    hosts.add(host);
                }
            }
        }
    }

    private boolean isPublicTransitHost(String host) {
        for (String pub : PUBLIC_TRANSIT_DOMAINS) {
            if (host.equals(pub) || host.endsWith("." + pub)) {
                return true;
            }
        }
        return false;
    }
}
