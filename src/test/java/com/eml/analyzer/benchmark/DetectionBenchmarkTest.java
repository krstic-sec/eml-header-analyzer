package com.eml.analyzer.benchmark;

import com.eml.analyzer.analyzer.AuthenticationAnalyzer;
import com.eml.analyzer.analyzer.RoutingTimelineAnalyzer;
import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.model.UrlHausResult;
import com.eml.analyzer.security.ArchiveSafetyGuard;
import com.eml.analyzer.security.SsrfSafeUrlChecker;
import com.eml.analyzer.service.AbuseIpDbService;
import com.eml.analyzer.service.BodyAndAttachmentParserService;
import com.eml.analyzer.service.CaseManagementService;
import com.eml.analyzer.service.DnsForensicsService;
import com.eml.analyzer.service.EmlHeaderParserService;
import com.eml.analyzer.service.EvidenceCorrelationService;
import com.eml.analyzer.service.IpEnrichmentService;
import com.eml.analyzer.service.RdapService;
import com.eml.analyzer.service.ReportExportService;
import com.eml.analyzer.service.RiskScoringService;
import com.eml.analyzer.service.UrlHausService;
import com.eml.analyzer.service.VirusTotalService;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;

import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

/**
 * Deterministic, 100% offline Detection Benchmark &amp; Calibration Suite (Phase 4 Sections 7 &amp; 11.E).
 */
class DetectionBenchmarkTest {

    private static final String MALICIOUS_PE_SHA256 = EmailHeaderUtils.sha256Hex(
            Base64.getDecoder().decode("TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final ArchiveSafetyGuard archiveGuard = new ArchiveSafetyGuard();
    private final BodyAndAttachmentParserService bodyParser = new BodyAndAttachmentParserService(archiveGuard);
    private final AuthenticationAnalyzer authAnalyzer = new AuthenticationAnalyzer();
    private final RoutingTimelineAnalyzer routingAnalyzer = new RoutingTimelineAnalyzer();
    private final EvidenceCorrelationService correlationService = new EvidenceCorrelationService();
    private final RiskScoringService riskScoringService = new RiskScoringService(correlationService);
    private final ReportExportService exportService = new ReportExportService(objectMapper);

    @TempDir
    Path tempDir;

    private EmlHeaderParserService standardWorkbench;
    private EmlHeaderParserService missingDnsWorkbench;
    private EmlHeaderParserService unavailableTiWorkbench;

    @BeforeEach
    void setUp() throws Exception {
        Map<String, List<String>> dnsZone = new HashMap<>();
        loadKeysIntoZone("corpus/mock-dns-keys.properties", dnsZone);
        loadKeysIntoZone("benchmark/benchmark-dns-keys.properties", dnsZone);

        // Authorized SPF, DMARC & MX records for legitimate and compromised-account scenarios
        dnsZone.put("TXT:trusted-corp.example", List.of("v=spf1 ip4:93.184.216.0/24 -all"));
        dnsZone.put("TXT:_dmarc.trusted-corp.example", List.of("v=DMARC1; p=reject; adkim=r; aspf=r"));
        dnsZone.put("MX:trusted-corp.example", List.of("10 mx01.trusted-corp.example."));

        dnsZone.put("TXT:paypal.com", List.of("v=spf1 ip4:93.184.216.40/32 -all"));
        dnsZone.put("TXT:_dmarc.paypal.com", List.of("v=DMARC1; p=reject; adkim=r; aspf=r"));
        dnsZone.put("MX:paypal.com", List.of("10 mx.paypal.com."));

        dnsZone.put("TXT:microsoft.com", List.of("v=spf1 ip4:40.107.0.0/16 ip4:93.184.216.0/24 -all"));
        dnsZone.put("TXT:_dmarc.microsoft.com", List.of("v=DMARC1; p=reject; adkim=r; aspf=r"));
        dnsZone.put("MX:microsoft.com", List.of("10 microsoft-com.mail.protection.outlook.com."));

        dnsZone.put("TXT:mailer.thirdparty-esp.example", List.of("v=spf1 ip4:93.184.216.55/32 -all"));
        dnsZone.put("TXT:strict-bank.example", List.of("v=spf1 ip4:93.184.216.200/32 -all"));
        dnsZone.put("TXT:_dmarc.strict-bank.example", List.of("v=DMARC1; p=reject; adkim=s; aspf=s"));

        dnsZone.put("TXT:shady-drop.example", List.of("v=spf1 ip4:93.184.216.1/32 ~all"));
        dnsZone.put("TXT:paypa1-resolution.example", List.of("v=spf1 ip4:93.184.216.201/32 -all"));
        dnsZone.put("TXT:ms-invoice-portal.example", List.of("v=spf1 ip4:93.184.216.202/32 -all"));
        dnsZone.put("TXT:apple-verify-now.example", List.of("v=spf1 ip4:93.184.216.203/32 ~all"));
        dnsZone.put("TXT:rnicrosoft-account.example", List.of("v=spf1 ip4:93.184.216.204/32 -all"));

        DnsForensicsService mockDns = new DnsForensicsService((host, type) -> {
            String key = type.toUpperCase(Locale.ROOT) + ":" + host.toLowerCase(Locale.ROOT);
            return dnsZone.getOrDefault(key, List.of());
        }, true);

        VirusTotalService mockVt = new VirusTotalService("vt-bench-key", objectMapper, (url, key) -> {
            if (url.toLowerCase(Locale.ROOT).contains(MALICIOUS_PE_SHA256.toLowerCase(Locale.ROOT))) {
                return new VirusTotalService.RawHttpReply(200,
                        "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":54,\"suspicious\":3,\"harmless\":0,\"undetected\":15,\"timeout\":0}}}}");
            }
            return new VirusTotalService.RawHttpReply(200,
                    "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":0,\"suspicious\":0,\"harmless\":68,\"undetected\":4,\"timeout\":0}}}}");
        });

        AbuseIpDbService mockAbuse = new AbuseIpDbService("abuse-bench-key", objectMapper, (url, key) ->
                new AbuseIpDbService.RawHttpReply(200,
                        "{\"data\":{\"abuseConfidenceScore\":0,\"totalReports\":0,\"usageType\":\"Data Center\",\"isp\":\"ExampleNet\",\"countryCode\":\"DE\",\"isTor\":false}}"));

        UrlHausService mockUrlHaus = new UrlHausService(objectMapper, true, (endpoint, form) ->
                new UrlHausService.RawHttpReply(200, "{\"query_status\":\"no_results\"}"));

        RdapService mockRdap = createDomainAwareRdapService();

        IpEnrichmentService mockIp = new IpEnrichmentService(objectMapper, mockDns, mockVt, mockAbuse, true) {
            @Override
            public IpEnrichment enrich(IpEntry entry, boolean airGapped) {
                if (entry.internal() || airGapped) return super.enrich(entry, airGapped);
                return new IpEnrichment(
                        entry.ip(), entry.version(), false,
                        "mta.synthetic.example", "Germany", "DE", "Frankfurt", "AS64496", "Example Transit", false,
                        mockDns.checkSpamhausZen(entry.ip(), false),
                        mockVt.checkIp(entry.ip(), false),
                        mockAbuse.checkIp(entry.ip(), false)
                );
            }
        };

        CaseManagementService caseService = new CaseManagementService(tempDir.resolve("std").toString(), objectMapper);
        standardWorkbench = new EmlHeaderParserService(
                exportService, mockDns, mockIp, mockRdap, mockUrlHaus, mockVt, mockAbuse,
                bodyParser, authAnalyzer, routingAnalyzer, riskScoringService, caseService
        );

        // ADV-07 workbench: DNS times out
        DnsForensicsService timeoutDns = new DnsForensicsService((host, type) -> {
            throw new SocketTimeoutException("Simulated DNS timeout");
        }, true);
        IpEnrichmentService timeoutDnsIp = new IpEnrichmentService(objectMapper, timeoutDns, mockVt, mockAbuse, true) {
            @Override
            public IpEnrichment enrich(IpEntry entry, boolean airGapped) {
                if (entry.internal() || airGapped) return super.enrich(entry, airGapped);
                return new IpEnrichment(
                        entry.ip(), entry.version(), false,
                        "TIMEOUT", "N/A", "--", "Timed out", "N/A", "Timed out", false,
                        timeoutDns.checkSpamhausZen(entry.ip(), false),
                        mockVt.checkIp(entry.ip(), false),
                        mockAbuse.checkIp(entry.ip(), false)
                );
            }
        };
        missingDnsWorkbench = new EmlHeaderParserService(
                exportService, timeoutDns, timeoutDnsIp, mockRdap, mockUrlHaus, mockVt, mockAbuse,
                bodyParser, authAnalyzer, routingAnalyzer, riskScoringService,
                new CaseManagementService(tempDir.resolve("nodns").toString(), objectMapper)
        );

        // ADV-08 workbench: Threat-Intelligence providers unavailable / unconfigured
        VirusTotalService disabledVt = new VirusTotalService("", objectMapper);
        AbuseIpDbService disabledAbuse = new AbuseIpDbService("", objectMapper);
        UrlHausService rateLimitedUh = new UrlHausService(objectMapper, true, (ep, form) ->
                new UrlHausService.RawHttpReply(429, ""));
        IpEnrichmentService unavailTiIp = new IpEnrichmentService(objectMapper, mockDns, disabledVt, disabledAbuse, true) {
            @Override
            public IpEnrichment enrich(IpEntry entry, boolean airGapped) {
                if (entry.internal() || airGapped) return super.enrich(entry, airGapped);
                return new IpEnrichment(
                        entry.ip(), entry.version(), false,
                        "mta.synthetic.example", "Germany", "DE", "Frankfurt", "AS64496", "Example Transit", false,
                        mockDns.checkSpamhausZen(entry.ip(), false),
                        disabledVt.checkIp(entry.ip(), false),
                        disabledAbuse.checkIp(entry.ip(), false)
                );
            }
        };
        unavailableTiWorkbench = new EmlHeaderParserService(
                exportService, mockDns, unavailTiIp, new RdapService(objectMapper, false), rateLimitedUh, disabledVt, disabledAbuse,
                bodyParser, authAnalyzer, routingAnalyzer, riskScoringService,
                new CaseManagementService(tempDir.resolve("noti").toString(), objectMapper)
        );
    }

    @Test
    void confusionMatrixPrecisionRecallF1AndZeroDenominatorsAreExact() {
        ConfusionMatrix m = new ConfusionMatrix(8, 10, 2, 4);
        assertThat(m.total()).isEqualTo(24);
        assertThat(m.precision()).isCloseTo(8.0 / 10.0, within(1e-9));
        assertThat(m.recall()).isCloseTo(8.0 / 12.0, within(1e-9));
        double expectedF1 = 2.0 * (0.8 * (8.0 / 12.0)) / (0.8 + (8.0 / 12.0));
        assertThat(m.f1Score()).isCloseTo(expectedF1, within(1e-9));
        assertThat(m.accuracy()).isCloseTo(18.0 / 24.0, within(1e-9));

        // Explicit zero-denominator checks (TP + FP == 0, TP + FN == 0, Precision + Recall == 0, Total == 0)
        ConfusionMatrix allNeg = new ConfusionMatrix(0, 11, 0, 0);
        assertThat(allNeg.precision()).isZero();
        assertThat(allNeg.recall()).isZero();
        assertThat(allNeg.f1Score()).isZero();

        ConfusionMatrix zeroTpWithErrors = new ConfusionMatrix(0, 5, 3, 2);
        assertThat(zeroTpWithErrors.precision()).isZero();
        assertThat(zeroTpWithErrors.recall()).isZero();
        assertThat(zeroTpWithErrors.f1Score()).isZero();

        ConfusionMatrix empty = new ConfusionMatrix(0, 0, 0, 0);
        assertThat(empty.total()).isZero();
        assertThat(empty.accuracy()).isZero();
        assertThat(empty.precision()).isZero();
        assertThat(empty.recall()).isZero();
        assertThat(empty.f1Score()).isZero();
    }

    @Test
    void full25ScenarioCorpusBenchmarkIsRepeatablePreservesLegitimateMailAndMeasuresEdgeCasesHonestly() throws Exception {
        List<BenchmarkScenarioSpec> corpus = build25ScenarioCorpus();
        DetectionBenchmarkEvaluator evaluator = new DetectionBenchmarkEvaluator();

        BenchmarkSuiteReport run1 = evaluator.evaluate(this::dispatchScenario, corpus, DetectionBenchmarkEvaluator.DEFAULT_DETECTION_THRESHOLD);
        BenchmarkSuiteReport run2 = evaluator.evaluate(this::dispatchScenario, corpus, DetectionBenchmarkEvaluator.DEFAULT_DETECTION_THRESHOLD);

        // 1. Repeatable & deterministic across independent executions
        assertThat(run1.overallMatrix()).isEqualTo(run2.overallMatrix());
        for (int i = 0; i < run1.outcomes().size(); i++) {
            BenchmarkCaseOutcome a = run1.outcomes().get(i);
            BenchmarkCaseOutcome b = run2.outcomes().get(i);
            assertThat(a.riskScore()).as(a.scenarioId()).isEqualTo(b.riskScore());
            assertThat(a.confidenceScore()).as(a.scenarioId()).isEqualTo(b.confidenceScore());
            assertThat(a.coverageScore()).as(a.scenarioId()).isEqualTo(b.coverageScore());
            assertThat(a.classificationOutcome()).as(a.scenarioId()).isEqualTo(b.classificationOutcome());
            assertThat(a.automatedVerdict()).as(a.scenarioId()).isEqualTo(b.automatedVerdict());
        }

        // 2. LEGITIMATE group (8/8 TN, 0 FP)
        ConfusionMatrix legitMatrix = run1.groupReports().get("LEGITIMATE").confusionMatrix();
        assertThat(legitMatrix.total()).isEqualTo(8);
        assertThat(legitMatrix.tn()).isEqualTo(8);
        assertThat(legitMatrix.fp()).isZero();

        // 3. PHISHING group (8/8 TP, 0 FN)
        ConfusionMatrix phishMatrix = run1.groupReports().get("PHISHING").confusionMatrix();
        assertThat(phishMatrix.total()).isEqualTo(8);
        assertThat(phishMatrix.tp()).isEqualTo(8);
        assertThat(phishMatrix.fn()).isZero();
        assertThat(phishMatrix.precision()).isEqualTo(1.0);
        assertThat(phishMatrix.recall()).isEqualTo(1.0);
        assertThat(phishMatrix.f1Score()).isEqualTo(1.0);

        // 4. ADVANCED group (9 scenarios: 5 TP, 3 TN, 0 FP, 1 documented FN on ADV-02 conversational compromised-account BEC)
        ConfusionMatrix advMatrix = run1.groupReports().get("ADVANCED").confusionMatrix();
        assertThat(advMatrix.total()).isEqualTo(9);
        assertThat(advMatrix.tp()).isEqualTo(5);
        assertThat(advMatrix.tn()).isEqualTo(3);
        assertThat(advMatrix.fp()).isZero();
        assertThat(advMatrix.fn()).isEqualTo(1);

        // Verify ADV-01 (compromised sender domain passing SPF/DKIM/DMARC with phishing link/form) is detected (TP)
        // while Confidence is bounded to MEDIUM (< 75%) due to contradictory passing authentication
        BenchmarkCaseOutcome adv01 = findOutcome(run1, "ADV-01");
        assertThat(adv01.classificationOutcome()).isEqualTo("TP");
        assertThat(adv01.riskScore()).isGreaterThanOrEqualTo(50);
        assertThat(adv01.confidenceLevel()).isEqualTo("MEDIUM");
        assertThat(adv01.confidenceScore()).isLessThanOrEqualTo(74);

        // Verify ADV-02 (pure conversational plain-text BEC from genuinely authenticated internal account) is honestly reported as FN
        BenchmarkCaseOutcome adv02 = findOutcome(run1, "ADV-02");
        assertThat(adv02.classificationOutcome()).isEqualTo("FN");
        assertThat(adv02.riskScore()).isLessThan(25);

        // Verify ADV-07 (missing DNS) & ADV-08 (unavailable TI) never inflate Risk (both TN) while degrading Coverage
        BenchmarkCaseOutcome adv07 = findOutcome(run1, "ADV-07");
        assertThat(adv07.classificationOutcome()).isEqualTo("TN");
        assertThat(adv07.automatedVerdict()).isEqualTo("UNVERIFIED_LOW_RISK");
        assertThat(adv07.coverageScore()).isLessThan(65);

        BenchmarkCaseOutcome adv08 = findOutcome(run1, "ADV-08");
        assertThat(adv08.classificationOutcome()).isEqualTo("TN");
        assertThat(adv08.riskScore()).isZero();
        assertThat(adv08.coverageScore()).isLessThan(100);

        // 5. Overall 25-scenario confusion matrix & metrics
        ConfusionMatrix overall = run1.overallMatrix();
        assertThat(overall.total()).isEqualTo(25);
        assertThat(overall.tp()).isEqualTo(13);
        assertThat(overall.tn()).isEqualTo(11);
        assertThat(overall.fp()).isZero();
        assertThat(overall.fn()).isEqualTo(1);
        assertThat(overall.precision()).isCloseTo(1.0, within(1e-9));
        assertThat(overall.recall()).isCloseTo(13.0 / 14.0, within(1e-9));
        assertThat(overall.f1Score()).isCloseTo(26.0 / 27.0, within(1e-9));

        String summaryMd = run1.toMarkdownSummary();
        assertThat(summaryMd).contains("OVERALL CORPUS", "LEGITIMATE", "PHISHING", "ADVANCED");
        System.out.println("\n" + summaryMd);
    }

    private AnalysisResult dispatchScenario(BenchmarkScenarioSpec spec) {
        if ("ADV-07".equals(spec.scenarioId())) {
            return missingDnsWorkbench.analyze(spec.artifact(), false);
        }
        if ("ADV-08".equals(spec.scenarioId())) {
            return unavailableTiWorkbench.analyze(spec.artifact(), false);
        }
        return standardWorkbench.analyze(spec.artifact(), spec.airGapped());
    }

    private static BenchmarkCaseOutcome findOutcome(BenchmarkSuiteReport report, String id) {
        return report.outcomes().stream()
                .filter(o -> id.equals(o.scenarioId()))
                .findFirst()
                .orElseThrow();
    }

    private static List<BenchmarkScenarioSpec> build25ScenarioCorpus() throws Exception {
        return List.of(
                // LEGITIMATE (8)
                new BenchmarkScenarioSpec("LEGIT-01", "LEGITIMATE", "Routine business correspondence with valid SPF/DKIM/DMARC",
                        false, load("corpus/01-legitimate-valid-auth.eml"), false),
                new BenchmarkScenarioSpec("LEGIT-02", "LEGITIMATE", "Legitimate Microsoft billing notification",
                        false, load("samples/targeted/scenario-b-legitimate-microsoft-billing.eml"), false),
                new BenchmarkScenarioSpec("LEGIT-03", "LEGITIMATE", "Legitimate account preference update",
                        false, load("benchmark/legit-03-account-update.eml"), false),
                new BenchmarkScenarioSpec("LEGIT-04", "LEGITIMATE", "Official PayPal brand communication",
                        false, load("benchmark/legit-04-official-brand-comms.eml"), false),
                new BenchmarkScenarioSpec("LEGIT-05", "LEGITIMATE", "Marketing email with tracking pixel & aligned subdomain",
                        false, load("benchmark/legit-05-marketing-email.eml"), false),
                new BenchmarkScenarioSpec("LEGIT-06", "LEGITIMATE", "Engineering newsletter with List-Unsubscribe",
                        false, load("benchmark/legit-06-newsletter.eml"), false),
                new BenchmarkScenarioSpec("LEGIT-07", "LEGITIMATE", "Nested multipart email with legitimate PDF attachment",
                        false, load("corpus/07-nested-mime-multipart.eml"), false),
                new BenchmarkScenarioSpec("LEGIT-08", "LEGITIMATE", "Signed legitimate email without MTA Authentication-Results header",
                        false, load("corpus/13-missing-authentication-results.eml"), false),

                // PHISHING (8)
                new BenchmarkScenarioSpec("PHISH-01", "PHISHING", "PayPal brand impersonation with deceptive sign-in link",
                        true, load("benchmark/phish-01-brand-impersonation.eml"), false),
                new BenchmarkScenarioSpec("PHISH-02", "PHISHING", "HTML credential harvesting with embedded form, password input & deceptive links",
                        true, load("corpus/10-html-phishing-misleading-links.eml"), false),
                new BenchmarkScenarioSpec("PHISH-03", "PHISHING", "Fake Microsoft 365 overdue billing notice",
                        true, load("benchmark/phish-03-fake-billing-notice.eml"), false),
                new BenchmarkScenarioSpec("PHISH-04", "PHISHING", "Apple ID 24-hour account suspension lure on newly registered domain",
                        true, load("benchmark/phish-04-account-suspension-lure.eml"), false),
                new BenchmarkScenarioSpec("PHISH-05", "PHISHING", "Suspicious Reply-To BEC diversion with fake Re: thread",
                        true, load("corpus/06-spoofed-sender-replyto-mismatch.eml"), false),
                new BenchmarkScenarioSpec("PHISH-06", "PHISHING", "Direct sender domain spoofing failing SPF and DMARC p=reject",
                        true, load("benchmark/phish-06-spoofed-sender-domain.eml"), false),
                new BenchmarkScenarioSpec("PHISH-07", "PHISHING", "Malicious PE executable disguised as PDF attachment with VT hit",
                        true, load("benchmark/phish-07-malicious-attachment.eml"), false),
                new BenchmarkScenarioSpec("PHISH-08", "PHISHING", "Apple .mobileconfig device-management profile impersonation",
                        true, load("samples/targeted/scenario-a-microsoft-mobileconfig-impersonation.eml"), false),

                // ADVANCED (9)
                new BenchmarkScenarioSpec("ADV-01", "ADVANCED", "SPF/DKIM/DMARC passing on compromised sender domain with credential lure",
                        true, load("benchmark/adv-01-compromised-domain-passing-auth.eml"), false),
                new BenchmarkScenarioSpec("ADV-02", "ADVANCED", "Compromised legitimate account sending pure conversational plain-text BEC opener",
                        true, load("benchmark/adv-02-compromised-legitimate-account-bec.eml"), false),
                new BenchmarkScenarioSpec("ADV-03", "ADVANCED", "Lookalike rnicrosoft domain impersonating Microsoft billing",
                        true, load("benchmark/adv-03-lookalike-domain.eml"), false),
                new BenchmarkScenarioSpec("ADV-04", "ADVANCED", "Cyrillic Unicode/IDN Punycode homograph in From and hyperlinks",
                        true, load("corpus/11-idn-punycode-homograph.eml"), false),
                new BenchmarkScenarioSpec("ADV-05", "ADVANCED", "Legacy status notification with malformed MIME boundaries and charsets",
                        false, load("corpus/08-malformed-mime-structures.eml"), false),
                new BenchmarkScenarioSpec("ADV-06", "ADVANCED", "Forged MTA Authentication-Results=pass contradicting failed independent SPF/DKIM",
                        true, load("benchmark/adv-06-conflicting-auth-results.eml"), false),
                new BenchmarkScenarioSpec("ADV-07", "ADVANCED", "Clean operational email evaluated during complete DNS outage",
                        false, load("corpus/14-dns-and-ti-unavailable-timeout.eml"), false),
                new BenchmarkScenarioSpec("ADV-08", "ADVANCED", "Validly signed email evaluated with unavailable/unconfigured TI providers",
                        false, load("benchmark/adv-08-unavailable-ti-clean-mail.eml"), false),
                new BenchmarkScenarioSpec("ADV-09", "ADVANCED", "Mixed benign ESP SPF/DKIM pass + unsubscribe footer with unaligned bank spoof & deceptive link",
                        true, load("benchmark/adv-09-mixed-benign-and-suspicious.eml"), false)
        );
    }

    private static OriginalArtifact load(String resourcePath) throws Exception {
        byte[] raw = new ClassPathResource(resourcePath).getContentAsByteArray();
        String name = resourcePath.substring(resourcePath.lastIndexOf('/') + 1);
        return OriginalArtifact.fromUploadedBytes(raw, name);
    }

    private static void loadKeysIntoZone(String resourcePath, Map<String, List<String>> zone) throws Exception {
        Properties props = new Properties();
        try (InputStream is = new ClassPathResource(resourcePath).getInputStream()) {
            props.load(is);
        }
        for (String name : props.stringPropertyNames()) {
            zone.put("TXT:" + name.toLowerCase(Locale.ROOT), List.of(props.getProperty(name)));
        }
    }

    private RdapService createDomainAwareRdapService() {
        SsrfSafeUrlChecker.DnsResolver fakeDns = host -> new InetAddress[]{
                InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 50})
        };
        SsrfSafeUrlChecker.SocketConnector fakeConn = (addr, port, timeoutMs) -> new Socket() {
            private final ByteArrayOutputStream reqBuf = new ByteArrayOutputStream();

            @Override
            public OutputStream getOutputStream() {
                return reqBuf;
            }

            @Override
            public InputStream getInputStream() {
                String req = reqBuf.toString(StandardCharsets.UTF_8);
                boolean newlyReg = req.contains("apple-verify-now.example");
                String regDate = newlyReg ? java.time.Instant.now().minusSeconds(3 * 86_400L).toString() : "2019-04-10T00:00:00Z";
                String json = "{\"events\":[{\"eventAction\":\"registration\",\"eventDate\":\"" + regDate + "\"}]}";
                byte[] bodyBytes = json.getBytes(StandardCharsets.UTF_8);
                String rawHttp = "HTTP/1.1 200 OK\r\n"
                        + "Content-Type: application/rdap+json\r\n"
                        + "Content-Length: " + bodyBytes.length + "\r\n"
                        + "Connection: close\r\n\r\n"
                        + json;
                return new ByteArrayInputStream(rawHttp.getBytes(StandardCharsets.UTF_8));
            }

            @Override
            public boolean isConnected() {
                return true;
            }
        };
        SSLSocketFactory passthroughTls = new SSLSocketFactory() {
            @Override public String[] getDefaultCipherSuites() { return new String[0]; }
            @Override public String[] getSupportedCipherSuites() { return new String[0]; }
            @Override
            public Socket createSocket(Socket s, String host, int port, boolean autoClose) {
                return new javax.net.ssl.SSLSocket() {
                    private javax.net.ssl.SSLParameters params = new javax.net.ssl.SSLParameters();
                    @Override public InputStream getInputStream() throws java.io.IOException { return s.getInputStream(); }
                    @Override public OutputStream getOutputStream() throws java.io.IOException { return s.getOutputStream(); }
                    @Override public javax.net.ssl.SSLParameters getSSLParameters() { return params; }
                    @Override public void setSSLParameters(javax.net.ssl.SSLParameters p) { this.params = p; }
                    @Override public void startHandshake() {}
                    @Override public void close() throws java.io.IOException { if (autoClose) s.close(); }
                    @Override public String[] getSupportedCipherSuites() { return new String[0]; }
                    @Override public String[] getEnabledCipherSuites() { return new String[0]; }
                    @Override public void setEnabledCipherSuites(String[] suites) {}
                    @Override public String[] getSupportedProtocols() { return new String[]{"TLSv1.3"}; }
                    @Override public String[] getEnabledProtocols() { return new String[]{"TLSv1.3"}; }
                    @Override public void setEnabledProtocols(String[] protocols) {}
                    @Override public javax.net.ssl.SSLSession getSession() { return null; }
                    @Override public void addHandshakeCompletedListener(javax.net.ssl.HandshakeCompletedListener l) {}
                    @Override public void removeHandshakeCompletedListener(javax.net.ssl.HandshakeCompletedListener l) {}
                    @Override public void setUseClientMode(boolean mode) {}
                    @Override public boolean getUseClientMode() { return true; }
                    @Override public void setNeedClientAuth(boolean need) {}
                    @Override public boolean getNeedClientAuth() { return false; }
                    @Override public void setWantClientAuth(boolean want) {}
                    @Override public boolean getWantClientAuth() { return false; }
                    @Override public void setEnableSessionCreation(boolean flag) {}
                    @Override public boolean getEnableSessionCreation() { return true; }
                };
            }
            @Override public Socket createSocket(String h, int p) { throw new UnsupportedOperationException(); }
            @Override public Socket createSocket(String h, int p, InetAddress lh, int lp) { throw new UnsupportedOperationException(); }
            @Override public Socket createSocket(InetAddress h, int p) { throw new UnsupportedOperationException(); }
            @Override public Socket createSocket(InetAddress a, int p, InetAddress la, int lp) { throw new UnsupportedOperationException(); }
        };
        return new RdapService(objectMapper, new SsrfSafeUrlChecker(fakeDns, fakeConn, passthroughTls), true);
    }
}
