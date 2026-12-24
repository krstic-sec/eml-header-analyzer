package com.eml.analyzer.service;

import com.eml.analyzer.analyzer.AuthenticationAnalyzer;
import com.eml.analyzer.analyzer.RoutingTimelineAnalyzer;
import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.integration.ThreatIntelVerdict;
import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.CoverageCheckItem;
import com.eml.analyzer.model.CoverageCheckState;
import com.eml.analyzer.model.EvidenceCorrelation;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.LookupProvenance;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.model.ProviderDisagreement;
import com.eml.analyzer.model.RiskAssessment;
import com.eml.analyzer.model.RiskAssessment.ScoreContribution;
import com.eml.analyzer.model.SpamhausResult;
import com.eml.analyzer.model.UrlHausResult;
import com.eml.analyzer.model.VirusTotalResult;
import com.eml.analyzer.security.ArchiveSafetyGuard;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.SocketTimeoutException;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Comprehensive JUnit 5 Regression &amp; Integration Suite for Phase 4 Sections 11.A–11.D:
 * <ul>
 *   <li>11.A: Independent Risk, Confidence, and 11-Area Coverage</li>
 *   <li>11.B: Threat-Intelligence Provenance, Explicit States, Stale Outage Resilience, and Multi-Provider Conflicts</li>
 *   <li>11.C: Standardized Correlation Groups and Non-Destructive Duplicate Suppression</li>
 *   <li>11.D: Explainable Monotonic 6-Category Scoring, Thresholds, Report Parity, and PII Redaction</li>
 * </ul>
 */
class Phase4AnalyticalQualityTest {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final ArchiveSafetyGuard archiveGuard = new ArchiveSafetyGuard();
    private final BodyAndAttachmentParserService bodyParser = new BodyAndAttachmentParserService(archiveGuard);
    private final AuthenticationAnalyzer authAnalyzer = new AuthenticationAnalyzer();
    private final RoutingTimelineAnalyzer routingAnalyzer = new RoutingTimelineAnalyzer();
    private final EvidenceCorrelationService correlationService = new EvidenceCorrelationService();
    private final RiskScoringService riskScoringService = new RiskScoringService(correlationService);
    private final ReportExportService exportService = new ReportExportService(objectMapper);
    private final PiiRedactionService redactionService = new PiiRedactionService(exportService);

    @TempDir
    Path tempDir;

    private Map<String, List<String>> dnsZone;

    @BeforeEach
    void setUp() throws Exception {
        dnsZone = new HashMap<>();
        Properties props = new Properties();
        try (InputStream is = new ClassPathResource("corpus/mock-dns-keys.properties").getInputStream()) {
            props.load(is);
        }
        for (String name : props.stringPropertyNames()) {
            dnsZone.put("TXT:" + name.toLowerCase(Locale.ROOT), List.of(props.getProperty(name)));
        }
        dnsZone.put("TXT:trusted-corp.example", List.of("v=spf1 ip4:93.184.216.0/24 -all"));
        dnsZone.put("TXT:_dmarc.trusted-corp.example", List.of("v=DMARC1; p=reject; adkim=s; aspf=s"));
        dnsZone.put("MX:trusted-corp.example", List.of("10 mx01.trusted-corp.example."));
    }

    // =========================================================================
    // 11.A — RISK, CONFIDENCE AND COVERAGE INDEPENDENCE
    // =========================================================================

    @Test
    void section11A_highRiskWithLowConfidence_and_incompleteCoverageWithHighRisk() {
        EmlHeaderParserService airGappedParser = buildOfflineWorkbench("airgap");

        // Header-only / air-gapped message with 0 Received hops, unverified MTA header, fake Re: thread,
        // From vs Reply-To diversion, From vs Return-Path mismatch, and suspicious PHPMailer header:
        // High Risk (>= 50), yet Low Confidence (< 50%) and Incomplete Coverage (< 50%)!
        String uncorroboratedHeuristicEml = """
                Return-Path: <bounce@unverified-mailer.example>
                From: "Executive Desk" <ceo@corp-alpha.example>
                Reply-To: <drop-box@external-reply.example>
                To: finance@recipient-org.example
                Subject: Re: Urgent wire transfer instructions
                Date: Sat, 20 Dec 2026 10:00:00 +0000
                X-Mailer: PHPMailer 6.5
                MIME-Version: 1.0
                Content-Type: text/plain; charset="UTF-8"

                Please process the wire request today and reply directly to this email.
                """;

        AnalysisResult res = airGappedParser.analyze(uncorroboratedHeuristicEml, "high-risk-low-conf.eml", true);
        RiskAssessment ra = res.riskAssessment();

        assertThat(res.riskScore()).isGreaterThanOrEqualTo(50);
        assertThat(res.riskLevel()).isIn("HIGH", "CRITICAL");
        assertThat(ra.confidence()).isEqualTo("LOW");
        assertThat(ra.confidenceScore()).isLessThan(50);
        assertThat(ra.coverage()).isEqualTo("STATIC_ONLY");
        assertThat(ra.coverageScore()).isLessThan(50);
        assertThat(ra.incompleteChecks()).isNotEmpty();
        assertThat(ra.assessmentImprovementHints()).isNotEmpty();
    }

    @Test
    void section11A_lowRiskWithHighConfidence_and_notApplicableAreasDoNotPenalizeCoverage() throws Exception {
        // Plain-text verified email WITHOUT HTML, WITHOUT links, WITHOUT attachments, WITHOUT archives
        String plainNoLinksNoAtts = """
                Return-Path: <alerts@trusted-corp.example>
                Received: from mta01.trusted-corp.example ([93.184.216.10])
                	by mx01.recipient-org.example with ESMTPS id C101;
                	Thu, 18 Dec 2026 02:00:02 +0000
                Authentication-Results: mx01.recipient-org.example; spf=pass smtp.mailfrom=alerts@trusted-corp.example; dkim=pass header.d=trusted-corp.example; dmarc=pass header.from=trusted-corp.example
                From: "Trusted Corp Operations" <alerts@trusted-corp.example>
                To: noc-team@recipient-org.example
                Subject: Routine Shift Handover Complete
                Date: Thu, 18 Dec 2026 02:00:00 +0000
                Message-ID: <20261218020000.777@trusted-corp.example>
                MIME-Version: 1.0
                Content-Type: text/plain; charset="UTF-8"

                All shift handover checks completed with zero incidents.
                """;

        EmlHeaderParserService connectedWorkbench = buildConnectedCleanWorkbench("clean-plain", true, true);
        AnalysisResult res = connectedWorkbench.analyze(plainNoLinksNoAtts, "plain-clean.eml", false);
        RiskAssessment ra = res.riskAssessment();

        assertThat(res.riskScore()).isZero();
        assertThat(res.riskLevel()).isEqualTo("LOW");
        assertThat(ra.confidence()).isEqualTo("HIGH");
        assertThat(ra.confidenceScore()).isGreaterThanOrEqualTo(75);
        assertThat(ra.coverage()).isEqualTo("FULL");
        assertThat(ra.coverageScore()).isEqualTo(100);
        assertThat(ra.automatedVerdict()).isEqualTo("BENIGN_LOW_RISK");

        Map<String, CoverageCheckState> statesById = new HashMap<>();
        for (CoverageCheckItem item : ra.coverageChecks()) {
            statesById.put(item.areaId(), item.state());
        }
        assertThat(statesById).hasSize(11);
        assertThat(statesById.get("HTML_INSPECTION")).isEqualTo(CoverageCheckState.NOT_APPLICABLE);
        assertThat(statesById.get("URL_REPUTATION_CHECKS")).isEqualTo(CoverageCheckState.NOT_APPLICABLE);
        assertThat(statesById.get("ATTACHMENT_INSPECTION")).isEqualTo(CoverageCheckState.NOT_APPLICABLE);
        assertThat(statesById.get("ARCHIVE_INSPECTION")).isEqualTo(CoverageCheckState.NOT_APPLICABLE);
        assertThat(statesById.get("HEADER_PARSING")).isEqualTo(CoverageCheckState.COMPLETED);
        assertThat(statesById.get("AUTHENTICATION_ANALYSIS")).isEqualTo(CoverageCheckState.COMPLETED);
        assertThat(statesById.get("DNS_ANALYSIS")).isEqualTo(CoverageCheckState.COMPLETED);
        assertThat(statesById.get("THREAT_INTELLIGENCE_LOOKUPS")).isEqualTo(CoverageCheckState.COMPLETED);
    }

    @Test
    void section11A_missingThreatIntelApiKeysAndFailedStagesAreReflectedInCoverageWithoutInflatingRisk() throws Exception {
        byte[] raw01 = new ClassPathResource("corpus/01-legitimate-valid-auth.eml").getContentAsByteArray();
        OriginalArtifact art01 = OriginalArtifact.fromUploadedBytes(raw01, "01-legitimate-valid-auth.eml");

        // Missing VirusTotal & AbuseIPDB API keys: Risk stays 0, but TI coverage is UNAVAILABLE (never 100% FULL, never CLEAN!)
        EmlHeaderParserService noKeysWorkbench = buildConnectedCleanWorkbench("no-keys", false, false);
        AnalysisResult resNoKeys = noKeysWorkbench.analyze(art01, false);

        assertThat(resNoKeys.riskScore()).isZero();
        assertThat(resNoKeys.riskAssessment().coverageScore()).isLessThan(100);
        CoverageCheckItem tiCheck = resNoKeys.riskAssessment().coverageChecks().stream()
                .filter(c -> "THREAT_INTELLIGENCE_LOOKUPS".equals(c.areaId()))
                .findFirst().orElseThrow();
        assertThat(tiCheck.state()).isEqualTo(CoverageCheckState.UNAVAILABLE);
        assertThat(tiCheck.detail()).containsIgnoringCase("API key");

        List<LookupProvenance> disabledTiLookups = resNoKeys.externalLookups().stream()
                .filter(lp -> lp.lookupType().startsWith("TI_VIRUSTOTAL") || lp.lookupType().startsWith("TI_ABUSEIPDB"))
                .toList();
        assertThat(disabledTiLookups).isNotEmpty();
        assertThat(disabledTiLookups)
                .extracting(LookupProvenance::standardizedVerdict)
                .containsOnly(ThreatIntelVerdict.UNAVAILABLE)
                .doesNotContain(ThreatIntelVerdict.CLEAN);

        // Failed archive stage (ZIP bomb safety limit) marks ARCHIVE_INSPECTION as FAILED
        ByteArrayOutputStream zipBaos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(zipBaos)) {
            zos.putNextEntry(new ZipEntry("oversize.bin"));
            byte[] oneMb = new byte[1024 * 1024];
            for (int i = 0; i < 11; i++) zos.write(oneMb);
            zos.closeEntry();
        }
        String zipB64 = Base64.getEncoder().encodeToString(zipBaos.toByteArray());
        String zipBombEml = """
                From: sender@example.com
                To: user@recipient-org.example
                Subject: Archive test
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="ZBND"

                --ZBND
                Content-Type: text/plain

                Attached archive.
                --ZBND
                Content-Type: application/zip; name="bundle.zip"
                Content-Transfer-Encoding: base64
                Content-Disposition: attachment; filename="bundle.zip"

                %s
                --ZBND--
                """.formatted(zipB64);

        AnalysisResult zipRes = buildOfflineWorkbench("zipfail").analyze(zipBombEml, "zipbomb.eml", true);
        CoverageCheckItem archiveCheck = zipRes.riskAssessment().coverageChecks().stream()
                .filter(c -> "ARCHIVE_INSPECTION".equals(c.areaId()))
                .findFirst().orElseThrow();
        assertThat(archiveCheck.state()).isEqualTo(CoverageCheckState.FAILED);
    }

    // =========================================================================
    // 11.B — THREAT INTELLIGENCE PROVENANCE, STALENESS & CONFLICTS
    // =========================================================================

    @Test
    void section11B_allStandardizedVerdictStatesAndStaleOutageResilienceWorkDeterministically() {
        // 1. Verify strict non-collapsing mapping across all LookupStatus values
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.MALICIOUS, false)).isEqualTo(ThreatIntelVerdict.MALICIOUS);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.SUSPICIOUS, false)).isEqualTo(ThreatIntelVerdict.SUSPICIOUS);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.CLEAN, false)).isEqualTo(ThreatIntelVerdict.CLEAN);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.NO_RESULT, false)).isEqualTo(ThreatIntelVerdict.UNKNOWN);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.DISABLED, false)).isEqualTo(ThreatIntelVerdict.UNAVAILABLE);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.RATE_LIMITED, false)).isEqualTo(ThreatIntelVerdict.UNAVAILABLE);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.TIMEOUT, false)).isEqualTo(ThreatIntelVerdict.TIMEOUT);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.LOOKUP_FAILED, false)).isEqualTo(ThreatIntelVerdict.ERROR);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.AIR_GAPPED, false)).isEqualTo(ThreatIntelVerdict.NOT_CHECKED);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.NOT_APPLICABLE, false)).isEqualTo(ThreatIntelVerdict.NOT_CHECKED);
        assertThat(ThreatIntelVerdict.fromLookupStatus(LookupStatus.STALE, true)).isEqualTo(ThreatIntelVerdict.STALE);

        // 2. Stale-on-outage resilience across VirusTotalService, AbuseIpDbService, and UrlHausService
        AtomicLong clock = new AtomicLong(1_700_000_000_000L);
        AtomicBoolean providerDown = new AtomicBoolean(false);
        AtomicBoolean returnCleanAfterRecovery = new AtomicBoolean(false);

        VirusTotalService vt = new VirusTotalService("vt-key", objectMapper, (url, key) -> {
            if (providerDown.get()) throw new SocketTimeoutException("VT gateway timeout");
            if (returnCleanAfterRecovery.get()) {
                return new VirusTotalService.RawHttpReply(200,
                        "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":0,\"suspicious\":0,\"harmless\":70,\"undetected\":2}}}}");
            }
            return new VirusTotalService.RawHttpReply(200,
                    "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":7,\"suspicious\":1,\"harmless\":60,\"undetected\":4}}}}");
        }, clock::get);

        AbuseIpDbService abuse = new AbuseIpDbService("abuse-key", objectMapper, (url, key) -> {
            if (providerDown.get()) return new AbuseIpDbService.RawHttpReply(503, "Service Unavailable");
            return new AbuseIpDbService.RawHttpReply(200,
                    "{\"data\":{\"abuseConfidenceScore\":92,\"totalReports\":44,\"usageType\":\"ISP\",\"isp\":\"BadISP\",\"countryCode\":\"RU\",\"isTor\":false}}");
        }, clock::get);

        UrlHausService uh = new UrlHausService(objectMapper, true, (ep, form) -> {
            if (providerDown.get()) throw new SocketTimeoutException("URLhaus timeout");
            return new UrlHausService.RawHttpReply(200,
                    "{\"query_status\":\"ok\",\"url_status\":\"online\",\"threat\":\"malware_download\",\"tags\":[\"elf\"]}");
        }, clock::get);

        // Step A: Fresh lookup at t=0
        VirusTotalResult vtFresh = vt.checkIp("93.184.215.55", false);
        AbuseIpDbResult abFresh = abuse.checkIp("93.184.215.55", false);
        UrlHausResult uhFresh = uh.checkUrl("https://93.184.215.55/drop.bin", false);
        assertThat(vtFresh.lookupStatus()).isEqualTo(LookupStatus.MALICIOUS);
        assertThat(vtFresh.cached()).isFalse();
        assertThat(abFresh.lookupStatus()).isEqualTo(LookupStatus.MALICIOUS);
        assertThat(uhFresh.lookupStatus()).isEqualTo(LookupStatus.MALICIOUS);

        // Step B: Cached hit within 300s TTL (t = +120s)
        clock.addAndGet(120_000L);
        VirusTotalResult vtCached = vt.checkIp("93.184.215.55", false);
        assertThat(vtCached.cached()).isTrue();
        assertThat(vtCached.lookupStatus()).isEqualTo(LookupStatus.MALICIOUS);
        assertThat(vtCached.cacheTtlSeconds()).isEqualTo(180L);

        // Step C: Provider outage after 300s TTL expires (t = +420s) -> serves STALE fallback without losing intelligence!
        clock.addAndGet(300_000L); // total +420s (> 300s fresh TTL, < 3600s stale retention)
        providerDown.set(true);

        VirusTotalResult vtStale = vt.checkIp("93.184.215.55", false);
        AbuseIpDbResult abStale = abuse.checkIp("93.184.215.55", false);
        UrlHausResult uhStale = uh.checkUrl("https://93.184.215.55/drop.bin", false);

        assertThat(vtStale.lookupStatus()).isEqualTo(LookupStatus.STALE);
        assertThat(vtStale.cached()).isTrue();
        assertThat(vtStale.malicious()).isEqualTo(7);
        assertThat(vtStale.error()).containsIgnoringCase("Stale cached result");

        assertThat(abStale.lookupStatus()).isEqualTo(LookupStatus.STALE);
        assertThat(abStale.abuseConfidenceScore()).isEqualTo(92);

        assertThat(uhStale.lookupStatus()).isEqualTo(LookupStatus.STALE);
        assertThat(uhStale.listed()).isTrue();

        // Step D: Provider recovers -> stale entry is replaced cleanly by fresh live result
        clock.addAndGet(30_000L);
        providerDown.set(false);
        returnCleanAfterRecovery.set(true);
        VirusTotalResult vtRecovered = vt.checkIp("93.184.215.55", false);
        assertThat(vtRecovered.lookupStatus()).isEqualTo(LookupStatus.CLEAN);
        assertThat(vtRecovered.cached()).isFalse();

        // Air-gapped check returns AIR_GAPPED (NOT_CHECKED)
        assertThat(vt.checkIp("93.184.215.55", true).lookupStatus()).isEqualTo(LookupStatus.AIR_GAPPED);
    }

    @Test
    void section11B_conflictingProviderVerdictsArePreservedWithoutScoreAveragingAndDistinguishedFromUnknown() {
        // Provider conflict on IP: VirusTotal says MALICIOUS (8/90) while AbuseIPDB (0%) and Spamhaus say CLEAN
        IpEnrichment conflictingIp = new IpEnrichment(
                "93.184.215.200", "IPv4", false, "relay.example", "US", "US", "Ashburn", "AS64500", "CloudISP", false,
                new SpamhausResult("93.184.215.200", true, false, LookupStatus.CLEAN, List.of(), "Not listed"),
                new VirusTotalResult(true, true, true, LookupStatus.MALICIOUS, "ip", "93.184.215.200", 8, 1, 70, 11, 90, null, null),
                new AbuseIpDbResult(true, true, LookupStatus.CLEAN, "93.184.215.200", 0, 0, "Data Center", "CloudISP", "US", false, null, null)
        );

        // Non-conflict on IP: VirusTotal says NO_RESULT (UNKNOWN, absent from DB) while AbuseIPDB says MALICIOUS
        IpEnrichment unknownVsMaliciousIp = new IpEnrichment(
                "93.184.215.201", "IPv4", false, "relay2.example", "US", "US", "Ashburn", "AS64500", "CloudISP", false,
                new SpamhausResult("93.184.215.201", false, false, LookupStatus.DISABLED, List.of(), "Disabled"),
                new VirusTotalResult(true, true, false, LookupStatus.NO_RESULT, "ip", "93.184.215.201", 0, 0, 0, 0, 0, null, "404"),
                new AbuseIpDbResult(true, true, LookupStatus.MALICIOUS, "93.184.215.201", 85, 19, "Data Center", "CloudISP", "US", false, null, null)
        );

        Map<String, IpEnrichment> map = new HashMap<>();
        map.put(conflictingIp.ip(), conflictingIp);
        map.put(unknownVsMaliciousIp.ip(), unknownVsMaliciousIp);

        List<ProviderDisagreement> conflicts = EmlHeaderParserService.detectProviderDisagreements(map, List.of());
        assertThat(conflicts).hasSize(1);
        ProviderDisagreement pd = conflicts.get(0);
        assertThat(pd.iocType()).isEqualTo("IP");
        assertThat(pd.iocValue()).isEqualTo("93.184.215.200");
        assertThat(pd.conflictType()).isEqualTo("MALICIOUS_VS_CLEAN");
        assertThat(pd.adverseProviderSummaries()).anyMatch(s -> s.contains("VirusTotal API v3: MALICIOUS (8/90"));
        assertThat(pd.cleanProviderSummaries())
                .anyMatch(s -> s.contains("AbuseIPDB API v2: CLEAN"))
                .anyMatch(s -> s.contains("Spamhaus ZEN DNSBL: CLEAN"));
    }

    @Test
    void section11B_cleartextGeoIpIsDisabledByDefaultNeverClassifiedAsCleanAndPreservesExplicitOptInAndPtrProvenance() {
        DnsForensicsService mockDns = new DnsForensicsService((host, type) -> List.of(), true);
        VirusTotalService disabledVt = new VirusTotalService("", objectMapper);
        AbuseIpDbService disabledAbuse = new AbuseIpDbService("", objectMapper);

        // 1. SEC-03 & FOR-01 default behavior: cleartextGeoIpEnabled=false makes ZERO HTTP calls and reports DISABLED / UNAVAILABLE (never CLEAN)
        AtomicBoolean httpCalledWhenDisabled = new AtomicBoolean(false);
        IpEnrichmentService defaultGeoOff = new IpEnrichmentService(
                objectMapper, mockDns, disabledVt, disabledAbuse,
                true, false,
                arpa -> "relay01.sender.example.",
                url -> {
                    httpCalledWhenDisabled.set(true);
                    throw new AssertionError("Cleartext GeoIP HTTP must not be called when disabled by default");
                }
        );

        IpEnrichment defaultEnriched = defaultGeoOff.enrich(new IpEntry("93.184.216.44", "IPv4", false), false);
        assertThat(httpCalledWhenDisabled.get()).isFalse();
        assertThat(defaultEnriched.ptrRecord()).isEqualTo("relay01.sender.example");
        assertThat(defaultEnriched.ptrLookupStatus()).isEqualTo(LookupStatus.CLEAN);
        assertThat(defaultEnriched.geoLookupStatus()).isEqualTo(LookupStatus.DISABLED);
        assertThat(defaultEnriched.country()).isEqualTo("N/A");
        assertThat(defaultEnriched.geoFailureDetail()).contains("disabled by default");

        CaseManagementService cs = new CaseManagementService(tempDir.resolve("geo-off").toString(), objectMapper);
        EmlHeaderParserService workbenchGeoOff = new EmlHeaderParserService(
                exportService, mockDns, defaultGeoOff, new RdapService(objectMapper, false),
                new UrlHausService(objectMapper, false), disabledVt, disabledAbuse,
                bodyParser, authAnalyzer, routingAnalyzer, riskScoringService, cs
        );
        String sampleEml = """
                Received: from relay01.sender.example ([93.184.216.44]) by mx.local.example; Mon, 21 Dec 2026 10:00:00 +0000
                From: sender@sender.example
                To: analyst@local.example
                Subject: Provenance check
                Message-ID: <p1@sender.example>

                Test body.
                """;
        AnalysisResult resOff = workbenchGeoOff.analyze(sampleEml, "geo-off.eml", false);
        LookupProvenance geoProvOff = resOff.externalLookups().stream()
                .filter(lp -> "GEOIP_LOOKUP".equals(lp.lookupType()) && "93.184.216.44".equals(lp.queriedValue()))
                .findFirst().orElseThrow();
        assertThat(geoProvOff.resultState()).isEqualTo(LookupStatus.DISABLED);
        assertThat(geoProvOff.standardizedVerdict()).isEqualTo(ThreatIntelVerdict.UNAVAILABLE);
        assertThat(geoProvOff.standardizedVerdict()).isNotEqualTo(ThreatIntelVerdict.CLEAN);

        LookupProvenance ptrProv = resOff.externalLookups().stream()
                .filter(lp -> "DNS_PTR".equals(lp.lookupType()) && "93.184.216.44".equals(lp.queriedValue()))
                .findFirst().orElseThrow();
        assertThat(ptrProv.resultState()).isEqualTo(LookupStatus.CLEAN);
        assertThat(ptrProv.returnedResult()).contains("relay01.sender.example");

        // 2. Explicit opt-in (cleartextGeoIpEnabled=true) executes GeoIP, populates metadata, caches valid results, and maps timeout/rate-limit accurately
        AtomicBoolean simulateTimeout = new AtomicBoolean(false);
        IpEnrichmentService optInGeoOn = new IpEnrichmentService(
                objectMapper, mockDns, disabledVt, disabledAbuse,
                true, true,
                arpa -> null,
                url -> {
                    if (simulateTimeout.get()) {
                        throw new SocketTimeoutException("GeoIP read timed out");
                    }
                    return new IpEnrichmentService.RawHttpReply(200,
                            "{\"status\":\"success\",\"country\":\"Germany\",\"countryCode\":\"DE\",\"city\":\"Frankfurt\",\"isp\":\"ExampleISP\",\"org\":\"ExampleOrg\",\"as\":\"AS64496 Example\"}");
                }
        );

        IpEnrichment optInHit = optInGeoOn.enrich(new IpEntry("93.184.216.45", "IPv4", false), false);
        assertThat(optInHit.ptrLookupStatus()).isEqualTo(LookupStatus.NO_RESULT);
        assertThat(optInHit.geoLookupStatus()).isEqualTo(LookupStatus.CLEAN);
        assertThat(optInHit.country()).isEqualTo("Germany");
        assertThat(optInHit.asn()).isEqualTo("AS64496 Example");

        simulateTimeout.set(true);
        IpEnrichment timeoutGeo = optInGeoOn.enrich(new IpEntry("93.184.216.46", "IPv4", false), false);
        assertThat(timeoutGeo.geoLookupStatus()).isEqualTo(LookupStatus.TIMEOUT);
        assertThat(ThreatIntelVerdict.fromLookupStatus(timeoutGeo.geoLookupStatus(), false))
                .isEqualTo(ThreatIntelVerdict.TIMEOUT)
                .isNotEqualTo(ThreatIntelVerdict.CLEAN);
    }

    // =========================================================================
    // 11.C & 11.D — CORRELATION, NON-DESTRUCTIVE DEDUPLICATION & EXPLAINABLE SCORING
    // =========================================================================

    @Test
    void section11C_duplicateIndicatorsDoNotInflateRiskOrConfidenceWhileOriginalEvidenceAndCorrelationsRemainIntact() {
        EmlHeaderParserService parser = buildOfflineWorkbench("dedup");

        // Same Punycode domain in From AND body link (xn--mcrosoft-c2a.com),
        // 3 deceptive HTML anchors pointing to the SAME malicious domain (portal.evil-harvest.example),
        // repeated Microsoft brand references & repeated overdue-invoice lure phrases,
        // and 2 MIME attachment parts carrying the IDENTICAL .exe payload SHA-256!
        String dupHeavyPhish = """
                Return-Path: <bounce@mailer-drop.example>
                Received: from node.mailer-drop.example ([198.51.100.60]) by mx01.recipient-org.example; Sat, 20 Dec 2026 11:00:00 +0000
                Authentication-Results: mx01.recipient-org.example; spf=fail smtp.mailfrom=bounce@mailer-drop.example; dkim=fail; dmarc=fail
                From: "Microsoft Billing" <alert@xn--mcrosoft-c2a.com>
                Reply-To: <collect@reply-divert.example>
                To: victim@kompanija.rs
                Subject: Urgent: Microsoft 365 Overdue Invoice - Microsoft Account Suspended
                Date: Sat, 20 Dec 2026 10:59:00 +0000
                Message-ID: <dup-test@mailer-drop.example>
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="MIX_BND"

                --MIX_BND
                Content-Type: text/html; charset="UTF-8"

                <html><body>
                <p>Microsoft 365 overdue invoice payment declined. Your Microsoft subscription will be suspended within 24 hours. Update payment card immediately.</p>
                <p><a href="https://login.evil-harvest.example/step1">https://billing.microsoft.com/pay1</a></p>
                <p><a href="https://portal.evil-harvest.example/step2">https://billing.microsoft.com/pay2</a></p>
                <p><a href="https://sso.evil-harvest.example/step3">https://account.microsoft.com/pay3</a></p>
                <p><a href="https://xn--mcrosoft-c2a.com/verify">Verify IDN Portal</a></p>
                </body></html>
                --MIX_BND
                Content-Type: application/octet-stream; name="Invoice_Copy1.exe"
                Content-Transfer-Encoding: base64
                Content-Disposition: attachment; filename="Invoice_Copy1.exe"

                TVqQAAMAAAAEAAAA
                --MIX_BND
                Content-Type: application/octet-stream; name="Invoice_Copy2.exe"
                Content-Transfer-Encoding: base64
                Content-Disposition: attachment; filename="Invoice_Copy2.exe"

                TVqQAAMAAAAEAAAA
                --MIX_BND--
                """;

        AnalysisResult res = parser.analyze(dupHeavyPhish, "dup-heavy.eml", true);
        RiskAssessment ra = res.riskAssessment();

        // 1. All 3 deceptive link findings remain visible with original URL evidence, but #2 and #3 are suppressed (0 applied points!)
        List<Finding> deceptiveFindings = res.findings().stream()
                .filter(f -> f.id().startsWith("LNK-DECEPTIVE-"))
                .toList();
        assertThat(deceptiveFindings).hasSize(3);
        assertThat(deceptiveFindings.get(0).duplicateSuppressed()).isFalse();
        assertThat(deceptiveFindings.get(1).duplicateSuppressed()).isTrue();
        assertThat(deceptiveFindings.get(1).duplicateOfFindingId()).isEqualTo("LNK-DECEPTIVE-01");
        assertThat(deceptiveFindings.get(1).evidence().get("defangedUrl")).contains("portal[.]evil-harvest[.]example/step2");
        assertThat(deceptiveFindings.get(2).duplicateSuppressed()).isTrue();

        // 2. Cross-stage IDN Punycode link matching From Punycode domain is suppressed against IDN-PUNY-FROM
        Finding linkPuny = res.findings().stream()
                .filter(f -> f.id().startsWith("LNK-PUNY-"))
                .findFirst().orElseThrow();
        assertThat(linkPuny.duplicateSuppressed()).isTrue();
        assertThat(linkPuny.duplicateOfFindingId()).isEqualTo("IDN-PUNY-FROM");

        // 3. Duplicate .exe attachment with identical SHA-256 across 2 MIME parts is suppressed on second part
        List<Finding> attFindings = res.findings().stream()
                .filter(f -> f.id().startsWith("ATT-SUSP-"))
                .toList();
        assertThat(attFindings).hasSize(2);
        assertThat(attFindings.get(0).duplicateSuppressed()).isFalse();
        assertThat(attFindings.get(1).duplicateSuppressed()).isTrue();
        assertThat(attFindings.get(1).duplicateOfFindingId()).isEqualTo(attFindings.get(0).id());

        // 4. Suppressed duplicates contribute 0 applied points in scoreBreakdown and initialCategoryScores > categoryScores
        assertThat(ra.suppressedDuplicateCount()).isGreaterThanOrEqualTo(4);
        assertThat(ra.initialCategoryScores().get("Links")).isGreaterThan(ra.categoryScores().get("Links"));
        assertThat(ra.initialCategoryScores().get("Attachments")).isGreaterThan(ra.categoryScores().get("Attachments"));
        for (ScoreContribution sc : ra.scoreBreakdown()) {
            if (sc.duplicateSuppressed()) {
                assertThat(sc.appliedWeight()).isZero();
                assertThat(sc.diminishingFactor()).isZero();
            }
        }

        // 5. Standardized Correlation Groups & cross-linked relatedFindingIds
        assertThat(res.correlations())
                .extracting(EvidenceCorrelation::correlationGroup)
                .contains("CREDENTIAL_HARVESTING", "BRAND_IMPERSONATION", "PAYMENT_FRAUD", "MALICIOUS_ATTACHMENT", "SENDER_SPOOFING");
        for (EvidenceCorrelation c : res.correlations()) {
            assertThat(c.findingIds().size()).isGreaterThanOrEqualTo(2);
            assertThat(c.supportingEvidence()).isNotEmpty();
        }
        Finding primaryDeceptive = deceptiveFindings.get(0);
        assertThat(primaryDeceptive.relatedFindingIds()).contains("LNK-DECEPTIVE-02", "CNT-BRAND-IMPERSONATION");
        assertThat(primaryDeceptive.correlationIds()).isNotEmpty();

        // 6. PII redaction masks recipient across all new Phase 4 analytical fields & reports
        AnalysisResult redacted = redactionService.redact(res);
        assertThat(redacted.piiRedacted()).isTrue();
        assertThat(redacted.to()).doesNotContain("victim@kompanija.rs");
        assertThat(redacted.markdownReport()).doesNotContain("victim@kompanija.rs");
    }

    @Test
    void section11D_diminishingReturnsAreMonotonicBoundsHoldAndReportsMatchRiskAssessment() throws Exception {
        EmlHeaderParserService parser = buildOfflineWorkbench("monotonic");

        String basePhish = """
                Return-Path: <billing@ms-portal-fake.example>
                From: "Microsoft Billing" <billing@ms-portal-fake.example>
                To: user@recipient-org.example
                Subject: Urgent: Microsoft 365 Overdue Invoice - Payment Declined
                MIME-Version: 1.0
                Content-Type: text/html; charset="UTF-8"

                <html><body>
                <p>Your Microsoft 365 subscription payment failed. Update your billing method within 24 hours.</p>
                </body></html>
                """;

        String phishPlusPixel = """
                Return-Path: <billing@ms-portal-fake.example>
                From: "Microsoft Billing" <billing@ms-portal-fake.example>
                To: user@recipient-org.example
                Subject: Urgent: Microsoft 365 Overdue Invoice - Payment Declined
                MIME-Version: 1.0
                Content-Type: text/html; charset="UTF-8"

                <html><body>
                <p>Your Microsoft 365 subscription payment failed. Update your billing method within 24 hours.</p>
                <img src="https://track.ms-portal-fake.example/open.gif" width="1" height="1">
                </body></html>
                """;

        AnalysisResult rBase = parser.analyze(basePhish, "base.eml", true);
        AnalysisResult rWithPixel = parser.analyze(phishPlusPixel, "plus-pixel.eml", true);

        // Monotonicity invariant: adding a 5-pt tracking pixel MUST NEVER decrease Content score or overall riskScore!
        // CNT-BRAND-IMPERSONATION (24 * 1.0 = 24) + CNT-BILLING-LURE (20 * 0.65 = 13) = 37
        // With CNT-PIXEL (5 * 0.40 = 2): 24 + 13 + 2 = 39 (> 37!)
        assertThat(rBase.riskAssessment().categoryScores().get("Content")).isEqualTo(37);
        assertThat(rWithPixel.riskAssessment().categoryScores().get("Content")).isEqualTo(39);
        assertThat(rWithPixel.riskAssessment().initialCategoryScores().get("Content")).isEqualTo(49);
        assertThat(rWithPixel.riskScore()).isGreaterThan(rBase.riskScore());
        assertThat(rWithPixel.riskScore()).isBetween(0, 100);

        // Verify Markdown and STIX 2.1 report consistency
        assertThat(rWithPixel.markdownReport())
                .contains("Six-Category Risk Breakdown & Explainable Scoring")
                .contains("Analysis Coverage Matrix")
                .contains("Primary Assessment Drivers")
                .contains("Recommended Evidence to Improve Assessment");

        JsonNode stix = objectMapper.readTree(rWithPixel.stixBundleJson());
        JsonNode reportObj = null;
        for (JsonNode obj : stix.path("objects")) {
            if ("report".equals(obj.path("type").asText())) {
                reportObj = obj;
                break;
            }
        }
        assertThat(reportObj).isNotNull();
        JsonNode analytical = reportObj.path("x_eml_forensics_analytical_assessment");
        assertThat(analytical.path("risk_score").asInt()).isEqualTo(rWithPixel.riskScore());
        assertThat(analytical.path("confidence_score").asInt()).isEqualTo(rWithPixel.riskAssessment().confidenceScore());
        assertThat(analytical.path("coverage_score").asInt()).isEqualTo(rWithPixel.riskAssessment().coverageScore());
    }

    private EmlHeaderParserService buildOfflineWorkbench(String subDir) {
        DnsForensicsService offlineDns = new DnsForensicsService(false);
        VirusTotalService disabledVt = new VirusTotalService("", objectMapper);
        AbuseIpDbService disabledAbuse = new AbuseIpDbService("", objectMapper);
        IpEnrichmentService offlineIp = new IpEnrichmentService(objectMapper, offlineDns, disabledVt, disabledAbuse, false);
        RdapService offlineRdap = new RdapService(objectMapper, false);
        UrlHausService offlineUh = new UrlHausService(objectMapper, false);
        CaseManagementService cs = new CaseManagementService(tempDir.resolve(subDir).toString(), objectMapper);
        return new EmlHeaderParserService(
                exportService, offlineDns, offlineIp, offlineRdap, offlineUh, disabledVt, disabledAbuse,
                bodyParser, authAnalyzer, routingAnalyzer, riskScoringService, cs
        );
    }

    private EmlHeaderParserService buildConnectedCleanWorkbench(String subDir, boolean enableVt, boolean enableAbuse) throws Exception {
        DnsForensicsService mockDns = new DnsForensicsService((host, type) -> {
            String key = type.toUpperCase(Locale.ROOT) + ":" + host.toLowerCase(Locale.ROOT);
            return dnsZone.getOrDefault(key, List.of());
        }, true);

        VirusTotalService vt = enableVt
                ? new VirusTotalService("vt-key", objectMapper, (u, k) -> new VirusTotalService.RawHttpReply(200,
                        "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":0,\"suspicious\":0,\"harmless\":68,\"undetected\":4}}}}"))
                : new VirusTotalService("", objectMapper);

        AbuseIpDbService abuse = enableAbuse
                ? new AbuseIpDbService("abuse-key", objectMapper, (u, k) -> new AbuseIpDbService.RawHttpReply(200,
                        "{\"data\":{\"abuseConfidenceScore\":0,\"totalReports\":0,\"usageType\":\"Data Center\",\"isp\":\"ISP\",\"countryCode\":\"DE\",\"isTor\":false}}"))
                : new AbuseIpDbService("", objectMapper);

        UrlHausService uh = new UrlHausService(objectMapper, true, (ep, f) ->
                new UrlHausService.RawHttpReply(200, "{\"query_status\":\"no_results\"}"));

        RdapService rdap = new RdapService(objectMapper, false) {
            @Override
            public com.eml.analyzer.model.RdapDomainInfo lookupDomain(String sourceField, String domain, boolean airGapped) {
                return new com.eml.analyzer.model.RdapDomainInfo(
                        sourceField, domain, true, true, LookupStatus.CLEAN,
                        "2019-01-01T00:00:00Z", 2500L, false, "Example Registrar",
                        "2026-12-20T00:00:00Z", null, false, 300L
                );
            }
        };

        IpEnrichmentService ipSvc = new IpEnrichmentService(objectMapper, mockDns, vt, abuse, true) {
            @Override
            public IpEnrichment enrich(IpEntry entry, boolean airGapped) {
                if (entry.internal() || airGapped) return super.enrich(entry, airGapped);
                return new IpEnrichment(
                        entry.ip(), entry.version(), false,
                        "mta.trusted-corp.example", "Germany", "DE", "Frankfurt", "AS64496", "ExampleNet", false,
                        mockDns.checkSpamhausZen(entry.ip(), false),
                        vt.checkIp(entry.ip(), false),
                        abuse.checkIp(entry.ip(), false)
                );
            }
        };

        CaseManagementService cs = new CaseManagementService(tempDir.resolve(subDir).toString(), objectMapper);
        return new EmlHeaderParserService(
                exportService, mockDns, ipSvc, rdap, uh, vt, abuse,
                bodyParser, authAnalyzer, routingAnalyzer, riskScoringService, cs
        );
    }
}
