package com.eml.analyzer.corpus;

import com.eml.analyzer.analyzer.AuthenticationAnalyzer;
import com.eml.analyzer.analyzer.RoutingTimelineAnalyzer;
import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.model.AbuseIpDbResult;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuthState;
import com.eml.analyzer.model.AuthenticationLayerSummary;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.model.LookupProvenance;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.model.UrlHausResult;
import com.eml.analyzer.model.VirusTotalResult;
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
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Deterministic, 100% offline Forensic Regression Corpus &amp; Protocol Verification Suite
 * covering Phase 2 Sections 3, 4, 5, 6, 7, and 8 across all 15 synthetic .eml fixtures.
 */
class ForensicRegressionCorpusTest {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final ArchiveSafetyGuard archiveGuard = new ArchiveSafetyGuard();
    private final BodyAndAttachmentParserService bodyParser = new BodyAndAttachmentParserService(archiveGuard);
    private final AuthenticationAnalyzer authAnalyzer = new AuthenticationAnalyzer();
    private final RoutingTimelineAnalyzer routingAnalyzer = new RoutingTimelineAnalyzer();
    private final EvidenceCorrelationService correlationService = new EvidenceCorrelationService();
    private final RiskScoringService riskScoringService = new RiskScoringService(correlationService);
    private final ReportExportService exportService = new ReportExportService(objectMapper);

    @TempDir
    Path tempCasesDir;

    private Map<String, List<String>> mockDnsZone;
    private CaseManagementService caseService;
    private EmlHeaderParserService deterministicWorkbench;

    @BeforeEach
    void setUp() throws Exception {
        caseService = new CaseManagementService(tempCasesDir.toString(), objectMapper);
        Properties keyProps = new Properties();
        try (InputStream is = new ClassPathResource("corpus/mock-dns-keys.properties").getInputStream()) {
            keyProps.load(is);
        }

        mockDnsZone = new HashMap<>();
        for (String name : keyProps.stringPropertyNames()) {
            mockDnsZone.put("TXT:" + name.toLowerCase(Locale.ROOT), List.of(keyProps.getProperty(name)));
        }

        // Mock SPF, DMARC, MX, BIMI & Spamhaus ZEN records for synthetic *.example domains
        mockDnsZone.put("TXT:trusted-corp.example", List.of("v=spf1 ip4:93.184.216.0/24 -all"));
        mockDnsZone.put("TXT:_dmarc.trusted-corp.example", List.of("v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:dmarc@trusted-corp.example"));
        mockDnsZone.put("MX:trusted-corp.example", List.of("10 mx01.trusted-corp.example."));
        mockDnsZone.put("TXT:default._bimi.trusted-corp.example", List.of("v=BIMI1; l=https://trusted-corp.example/logo.svg;"));

        mockDnsZone.put("TXT:mailer.thirdparty-esp.example", List.of("v=spf1 ip4:93.184.216.55/32 -all"));
        mockDnsZone.put("TXT:_dmarc.strict-bank.example", List.of("v=DMARC1; p=reject; adkim=s; aspf=s"));

        mockDnsZone.put("TXT:shady-drop.example", List.of("v=spf1 ip4:93.184.216.1/32 ~all"));

        DnsForensicsService mockDns = new DnsForensicsService((host, type) -> {
            String key = type.toUpperCase(Locale.ROOT) + ":" + host.toLowerCase(Locale.ROOT);
            return mockDnsZone.getOrDefault(key, List.of());
        }, true);

        VirusTotalService mockVt = new VirusTotalService("vt-synthetic-key", objectMapper, (url, key) -> {
            String body = "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":0,\"suspicious\":0,\"harmless\":68,\"undetected\":4,\"timeout\":0}}}}";
            return new VirusTotalService.RawHttpReply(200, body);
        });

        AbuseIpDbService mockAbuse = new AbuseIpDbService("abuse-synthetic-key", objectMapper, (url, key) -> {
            String body = "{\"data\":{\"abuseConfidenceScore\":0,\"totalReports\":0,\"usageType\":\"Data Center/Web Hosting/Transit\",\"isp\":\"ExampleNet\",\"countryCode\":\"DE\",\"isTor\":false}}";
            return new AbuseIpDbService.RawHttpReply(200, body);
        });

        UrlHausService mockUrlHaus = new UrlHausService(objectMapper, true, (endpoint, form) ->
                new UrlHausService.RawHttpReply(200, "{\"query_status\":\"no_results\"}"));

        // Mock SSRF-safe RDAP HTTP transport returning a 5-year-old registration (no live socket opened)
        RdapService mockRdap = createMockRdapService(200,
                "{\"events\":[{\"eventAction\":\"registration\",\"eventDate\":\"2020-01-15T00:00:00Z\"}]}", false);

        // IpEnrichmentService with live GeoIP HTTP disabled? Wait: we want Spamhaus/VT/AbuseIPDB active without live ip-api.com HTTP!
        // Subclassing IpEnrichmentService to avoid live ip-api.com / JNDI PTR while calling mockDns/mockVt/mockAbuse!
        IpEnrichmentService mockIpEnrichment = new IpEnrichmentService(objectMapper, mockDns, mockVt, mockAbuse, true) {
            @Override
            public com.eml.analyzer.model.IpEnrichment enrich(com.eml.analyzer.model.IpEntry entry, boolean airGapped) {
                if (entry.internal() || airGapped) {
                    return super.enrich(entry, airGapped);
                }
                return new com.eml.analyzer.model.IpEnrichment(
                        entry.ip(), entry.version(), false,
                        "mta.synthetic.example", "Germany", "DE", "Frankfurt", "AS64496", "Example Transit", false,
                        mockDns.checkSpamhausZen(entry.ip(), false),
                        mockVt.checkIp(entry.ip(), false),
                        mockAbuse.checkIp(entry.ip(), false)
                );
            }
        };

        deterministicWorkbench = new EmlHeaderParserService(
                exportService, mockDns, mockIpEnrichment, mockRdap, mockUrlHaus, mockVt, mockAbuse,
                bodyParser, authAnalyzer, routingAnalyzer, riskScoringService, caseService
        );
    }

    private static OriginalArtifact loadCorpusArtifact(String name) throws Exception {
        byte[] raw = new ClassPathResource("corpus/" + name).getContentAsByteArray();
        return OriginalArtifact.fromUploadedBytes(raw, name);
    }

    private static List<String> findingIds(AnalysisResult r) {
        return r.findings().stream().map(Finding::id).toList();
    }

    // =========================================================================
    // FIXTURES 01, 13 & 14: LEGITIMATE AUTH, MISSING AUTH HEADER, AND DNS/TI TIMEOUTS
    // =========================================================================

    @Test
    void corpus01_13_14_distinguishVerifiedCleanFromMissingHeaderAndUnavailableDnsWithoutRiskInflation() throws Exception {
        // 01: Legitimate email with full valid authentication & online telemetry
        OriginalArtifact art01 = loadCorpusArtifact("01-legitimate-valid-auth.eml");
        AnalysisResult res01 = deterministicWorkbench.analyze(art01, false);

        assertThat(res01.sha256()).isEqualTo(EmailHeaderUtils.sha256Hex(art01.rawBytes()));
        assertThat(res01.riskScore()).isZero();
        assertThat(res01.riskLevel()).isEqualTo("LOW");
        assertThat(res01.riskAssessment().automatedVerdict()).isEqualTo("BENIGN_LOW_RISK");
        assertThat(res01.riskAssessment().confidence()).isEqualTo("HIGH");
        assertThat(res01.riskAssessment().coverage()).isEqualTo("FULL");
        assertThat(res01.riskAssessment().coverageScore()).isEqualTo(100);

        AuthenticationLayerSummary layers01 = res01.authenticationResults().layerSummary();
        assertThat(layers01.independentVerification().spf()).isEqualTo(AuthState.PASS);
        assertThat(layers01.independentVerification().dkim()).isEqualTo(AuthState.PASS);
        assertThat(layers01.independentVerification().dmarc()).isEqualTo(AuthState.PASS);
        assertThat(layers01.mtaReported().spf()).isEqualTo(AuthState.PASS);
        assertThat(layers01.currentDns().queried()).isTrue();

        // 13: Validly signed & SPF-authorized email WITHOUT any MTA Authentication-Results header
        AnalysisResult res13 = deterministicWorkbench.analyze(loadCorpusArtifact("13-missing-authentication-results.eml"), false);
        assertThat(res13.riskScore()).isZero(); // Missing MTA header MUST NOT inflate risk score!
        assertThat(res13.riskAssessment().automatedVerdict()).isEqualTo("BENIGN_LOW_RISK");
        assertThat(findingIds(res13)).contains("AUTH-HDR-MISSING");
        Finding missingHdrFinding = res13.findings().stream().filter(f -> "AUTH-HDR-MISSING".equals(f.id())).findFirst().orElseThrow();
        assertThat(missingHdrFinding.baseWeight()).isZero();
        assertThat(res13.authenticationResults().layerSummary().mtaReported().headerPresent()).isFalse();
        assertThat(res13.authenticationResults().layerSummary().mtaReported().spf()).isEqualTo(AuthState.NOT_EVALUATED);
        assertThat(res13.authenticationResults().layerSummary().independentVerification().spf()).isEqualTo(AuthState.PASS);
        assertThat(res13.authenticationResults().layerSummary().independentVerification().dkim()).isEqualTo(AuthState.PASS);
        assertThat(res13.authenticationResults().layerSummary().independentVerification().dmarc()).isEqualTo(AuthState.PASS);

        // 14: Identical clean message evaluated when DNS and ALL Threat-Intelligence sources TIME OUT
        EmlHeaderParserService timeoutWorkbench = buildAllTimeoutWorkbench();
        AnalysisResult res14 = timeoutWorkbench.analyze(loadCorpusArtifact("14-dns-and-ti-unavailable-timeout.eml"), false);

        // Missing / timed-out DNS & TI results MUST NOT increase or decrease the threat score (still 0),
        // AND MUST NOT be treated as equivalent to res01 (Confidence LOW, Coverage < 50%, Verdict UNVERIFIED_LOW_RISK)!
        assertThat(res14.riskScore()).isZero();
        assertThat(res14.riskAssessment().automatedVerdict()).isEqualTo("UNVERIFIED_LOW_RISK");
        assertThat(res14.riskAssessment().confidence()).isEqualTo("LOW");
        assertThat(res14.riskAssessment().confidenceScore()).isLessThan(res01.riskAssessment().confidenceScore());
        assertThat(res14.riskAssessment().coverageScore()).isLessThan(50);

        AuthenticationLayerSummary layers14 = res14.authenticationResults().layerSummary();
        assertThat(layers14.independentVerification().spf()).isEqualTo(AuthState.TEMPERROR);
        assertThat(layers14.independentVerification().dkim()).isEqualTo(AuthState.UNAVAILABLE);
        assertThat(layers14.independentVerification().dmarc()).isEqualTo(AuthState.UNAVAILABLE);

        // Every timed-out TI / DNS lookup in provenance MUST report TIMEOUT (never CLEAN!)
        assertThat(res14.externalLookups()).isNotEmpty();
        assertThat(res14.externalLookups())
                .extracting(LookupProvenance::resultState)
                .contains(LookupStatus.TIMEOUT)
                .doesNotContain(LookupStatus.CLEAN);
    }

    // =========================================================================
    // FIXTURES 02, 03, 04, 05a, 05b & 06: PROTOCOL FAILURES & SEPARATION
    // =========================================================================

    @Test
    void corpus02_03_04_05_06_verifySpfDkimDmarcAlignmentArcAndSoftFailSeparation() throws Exception {
        // 02: SPF failure (deduplicated: AUTH-SPF-EVAL & AUTH-DMARC-EVAL fire once without duplicate MTA AUTH-SPF / AUTH-DMARC)
        AnalysisResult res02 = deterministicWorkbench.analyze(loadCorpusArtifact("02-spf-failure.eml"), false);
        assertThat(res02.authenticationResults().layerSummary().independentVerification().spf()).isEqualTo(AuthState.FAIL);
        assertThat(res02.authenticationResults().layerSummary().independentVerification().dmarc()).isEqualTo(AuthState.FAIL);
        assertThat(findingIds(res02)).contains("AUTH-SPF-EVAL", "AUTH-DMARC-EVAL")
                .doesNotContain("AUTH-SPF", "AUTH-DMARC");

        // 03: DKIM body tampered after signing -> BODY_HASH_MISMATCH
        AnalysisResult res03 = deterministicWorkbench.analyze(loadCorpusArtifact("03-dkim-failure.eml"), false);
        assertThat(res03.dkimVerifications()).hasSize(1);
        assertThat(res03.dkimVerifications().get(0).status()).isEqualTo("BODY_HASH_MISMATCH");
        assertThat(res03.authenticationResults().layerSummary().independentVerification().dkim()).isEqualTo(AuthState.FAIL);
        assertThat(findingIds(res03)).contains("AUTH-DKIM-CRYPTO").doesNotContain("AUTH-DKIM");

        // 04: DMARC alignment failure despite passing SPF & cryptographically verified DKIM on 3rd-party domain
        AnalysisResult res04 = deterministicWorkbench.analyze(loadCorpusArtifact("04-dmarc-alignment-failure.eml"), false);
        assertThat(res04.authenticationResults().layerSummary().independentVerification().spf()).isEqualTo(AuthState.PASS);
        assertThat(res04.authenticationResults().layerSummary().independentVerification().dkim()).isEqualTo(AuthState.PASS);
        assertThat(res04.authenticationResults().layerSummary().independentVerification().dmarc()).isEqualTo(AuthState.FAIL);
        assertThat(res04.authenticationResults().dmarcEvaluation().spfAuthenticated()).isTrue();
        assertThat(res04.authenticationResults().dmarcEvaluation().dkimAuthenticated()).isTrue();
        assertThat(res04.authenticationResults().dmarcEvaluation().spfAligned()).isFalse();
        assertThat(res04.authenticationResults().dmarcEvaluation().dkimAligned()).isFalse();
        assertThat(findingIds(res04)).contains("AUTH-DMARC-EVAL", "IDN-DOM-01");

        // 05a: Valid ARC chain -> CRYPTO_VERIFIED online, PARSED_ONLY_UNVERIFIED air-gapped
        OriginalArtifact art05a = loadCorpusArtifact("05a-arc-valid-chain.eml");
        AnalysisResult res05aOnline = deterministicWorkbench.analyze(art05a, false);
        assertThat(res05aOnline.arcValidation().cryptographicallyVerified()).isTrue();
        assertThat(res05aOnline.arcValidation().chainValidationStatus()).isEqualTo("CRYPTO_VERIFIED");
        assertThat(res05aOnline.authenticationResults().layerSummary().independentVerification().arc()).isEqualTo(AuthState.PASS);

        AnalysisResult res05aAirGap = deterministicWorkbench.analyze(art05a, true);
        assertThat(res05aAirGap.arcValidation().cryptographicallyVerified()).isFalse();
        assertThat(res05aAirGap.arcValidation().verificationLevel()).isEqualTo("PARSED_ONLY_UNVERIFIED");
        assertThat(res05aAirGap.authenticationResults().layerSummary().independentVerification().arc()).isEqualTo(AuthState.UNAVAILABLE);

        // 05b: Tampered ARC chain -> CRYPTO_FAIL & AUTH-ARC-FAIL
        AnalysisResult res05b = deterministicWorkbench.analyze(loadCorpusArtifact("05b-arc-invalid-chain.eml"), false);
        assertThat(res05b.arcValidation().cryptographicallyVerified()).isFalse();
        assertThat(res05b.arcValidation().chainValidationStatus()).isEqualTo("CRYPTO_FAIL");
        assertThat(findingIds(res05b)).contains("AUTH-ARC-FAIL");

        // 06: Spoofed sender, Return-Path & Reply-To mismatch, fake reply thread, and SOFTFAIL non-collapsing check
        AnalysisResult res06 = deterministicWorkbench.analyze(loadCorpusArtifact("06-spoofed-sender-replyto-mismatch.eml"), false);
        assertThat(res06.hasDomainMismatch()).isTrue();
        assertThat(res06.fakeReplyThread()).isTrue();
        assertThat(res06.authenticationResults().spf().standardizedState()).isEqualTo(AuthState.SOFTFAIL);
        assertThat(res06.authenticationResults().layerSummary().independentVerification().spf()).isEqualTo(AuthState.SOFTFAIL);
        assertThat(findingIds(res06)).contains("IDN-DOM-01", "IDN-DOM-02", "IDN-THREAD-01", "AUTH-SPF-EVAL");

        // Historical Authentication-Results header MUST NEVER be treated as independent verification proof
        String forgedMtaOnlyEml = """
                Received: from unknown-host.local ([10.0.0.5]) by mx01.recipient-org.example; Thu, 18 Dec 2026 03:00:00 +0000
                Authentication-Results: mx01.recipient-org.example; spf=pass; dkim=pass header.d=trusted-corp.example; dmarc=pass
                From: alerts@trusted-corp.example
                To: user@recipient-org.example
                Subject: Historical Header Claim Without Cryptographic Signature or Public Client IP
                Message-ID: <forged-ar@trusted-corp.example>

                Body without DKIM-Signature or public client IP.
                """;
        AnalysisResult forgedMtaRes = deterministicWorkbench.analyze(forgedMtaOnlyEml, "historical-ar-only.eml", false);
        AuthenticationLayerSummary forgedLayers = forgedMtaRes.authenticationResults().layerSummary();
        assertThat(forgedLayers.mtaReported().spf()).isEqualTo(AuthState.PASS);
        assertThat(forgedLayers.mtaReported().dkim()).isEqualTo(AuthState.PASS);
        assertThat(forgedLayers.mtaReported().dmarc()).isEqualTo(AuthState.PASS);
        // Independent verification MUST NOT report PASS!
        assertThat(forgedLayers.independentVerification().spf()).isEqualTo(AuthState.NOT_EVALUATED);
        assertThat(forgedLayers.independentVerification().dkim()).isEqualTo(AuthState.NONE);
        assertThat(forgedLayers.independentVerification().dmarc()).isNotEqualTo(AuthState.PASS);
        assertThat(forgedMtaRes.authenticationResults().dmarcEvaluation().evaluationResult()).isEqualTo("INDETERMINATE");
    }

    // =========================================================================
    // FIXTURES 07, 08 & 09: MIME, CHARSETS, RFC 2231/2047 FILENAMES & ATTACHMENTS
    // =========================================================================

    @Test
    void corpus07_08_09_verifyNestedMimeMalformedBoundariesRfc2231FilenamesAndMagicMismatches() throws Exception {
        // 07: Nested multipart/mixed -> related -> alternative + message/rfc822 + PDF
        OriginalArtifact art07 = loadCorpusArtifact("07-nested-mime-multipart.eml");
        byte[] beforeBytes = art07.rawBytes();
        AnalysisResult res07 = deterministicWorkbench.analyze(art07, false);
        assertThat(art07.rawBytes()).isEqualTo(beforeBytes); // Original evidence never mutated

        assertThat(res07.subject()).isEqualTo("Nested MIME Digest & Report");
        assertThat(res07.multipartMismatch()).isFalse();
        assertThat(res07.mimeTree().contentType()).isEqualTo("multipart/mixed");
        assertThat(res07.mimeTree().children()).hasSize(3); // related, message/rfc822, pdf
        assertThat(res07.extractedLinks()).extracting(ExtractedLink::defangedUrl)
                .contains("hxxps://docs[.]trusted-corp[.]example/q4-review",
                        "hxxps://kb[.]trusted-corp[.]example/rfc2046-notes");
        assertThat(res07.attachments()).extracting(AttachmentInfo::filename)
                .contains("Architecture_Summary.pdf");

        // 08: Malformed MIME structures (unclosed boundary, invalid Content-Type, unknown charset, QP edge cases, truncated Base64)
        AnalysisResult res08 = deterministicWorkbench.analyze(loadCorpusArtifact("08-malformed-mime-structures.eml"), false);
        assertThat(res08.htmlFindings()).extracting("code")
                .contains("MIME-INVALID-CONTENT-TYPE", "MIME-UNSUPPORTED-CHARSET", "MIME-MALFORMED-ENCODING", "MIME-UNCLOSED-BOUNDARY");
        assertThat(res08.extractedLinks()).extracting(ExtractedLink::defangedUrl)
                .contains("hxxps://status[.]legacy-system[.]example/check");
        assertThat(res08.attachments()).hasSize(1);
        AttachmentInfo truncAtt = res08.attachments().get(0);
        assertThat(truncAtt.filename()).isEqualTo("truncated.pdf");
        assertThat(truncAtt.malformedEncoding()).isTrue();
        assertThat(truncAtt.detectedMimeType()).isEqualTo("application/pdf"); // Salvaged valid "%PDF-1.7\n" prefix!

        // 09: Unicode & encoded filenames (RFC 2231 single with '+', RFC 2231 continuations, RFC 2047, traversal, duplicate + MZ magic mismatch, 0-byte empty)
        AnalysisResult res09 = deterministicWorkbench.analyze(loadCorpusArtifact("09-unicode-encoded-filenames.eml"), false);
        assertThat(res09.subject()).isEqualTo("Фактура и прилози");
        assertThat(res09.attachments()).hasSize(6);

        assertThat(res09.attachments().get(0).filename()).isEqualTo("Фактура+2026.pdf"); // '+' preserved, not turned into space!
        assertThat(res09.attachments().get(1).filename()).isEqualTo("Уговор_Анекс.pdf"); // RFC 2231 *0* + *1* + *2 continuations!
        assertThat(res09.attachments().get(2).filename()).isEqualTo("Извештај_Q4.pdf"); // RFC 2047 B-encoded filename!

        // Path traversal "../../etc/Statement.pdf" sanitized safely to "Statement.pdf"
        AttachmentInfo sanitizedStmt = res09.attachments().get(3);
        assertThat(sanitizedStmt.filename()).isEqualTo("Statement.pdf");
        assertThat(sanitizedStmt.filename()).doesNotContain("..", "/", "\\");
        assertThat(sanitizedStmt.declaredFilename()).isEqualTo("../../etc/Statement.pdf");

        // Second "Statement.pdf" has MZ PE executable magic bytes masquerading as application/pdf + duplicate filename!
        AttachmentInfo disguisedExe = res09.attachments().get(4);
        assertThat(disguisedExe.filename()).isEqualTo("Statement.pdf");
        assertThat(disguisedExe.duplicateFilename()).isTrue();
        assertThat(disguisedExe.contentTypeMismatch()).isTrue();
        assertThat(disguisedExe.detectedMimeType()).isEqualTo("application/x-dosexec");

        // 0-byte empty attachment captured rather than silently dropped
        AttachmentInfo emptyAtt = res09.attachments().get(5);
        assertThat(emptyAtt.filename()).isEqualTo("empty_placeholder.bin");
        assertThat(emptyAtt.sizeBytes()).isZero();
        assertThat(emptyAtt.emptyPayload()).isTrue();

        assertThat(findingIds(res09)).contains("ATT-MISMATCH-5", "ATT-DUPNAME-5");
    }

    // =========================================================================
    // FIXTURES 10, 11 & 12: URL/HTML FORENSICS, IDN HOMOGRAPHS & MALFORMED HEADERS
    // =========================================================================

    @Test
    void corpus10_11_12_verifyUrlEntitiesEmbeddedCredentialsMultiUrlIdnAndMalformedHeaders() throws Exception {
        // 10: HTML phishing email with entity-encoded href, deceptive visible URL, embedded '@' credentials,
        //     percent-encoding, multiple URLs per element (ping, data-saferedirecturl, meta refresh, form action),
        //     unclosed <a> tag, and defanged body URL
        AnalysisResult res10 = deterministicWorkbench.analyze(loadCorpusArtifact("10-html-phishing-misleading-links.eml"), false);

        List<String> hosts10 = res10.extractedLinks().stream().map(ExtractedLink::targetHost).toList();
        assertThat(hosts10).contains(
                "entity-login.phish-stage.example",
                "ping1.phish-stage.example",
                "ping2.phish-stage.example",
                "redir-attr.phish-stage.example",
                "cred-spoof.phish-stage.example",
                "percent-host.phish-stage.example",
                "meta-redirect.phish-stage.example",
                "form-post.phish-stage.example",
                "defanged-c2.phish-stage.example"
        );

        ExtractedLink deceptiveEntityLink = res10.extractedLinks().stream()
                .filter(l -> "entity-login.phish-stage.example".equals(l.targetHost()))
                .findFirst().orElseThrow();
        assertThat(deceptiveEntityLink.entityDecoded()).isTrue();
        assertThat(deceptiveEntityLink.deceptiveMismatch()).isTrue();
        assertThat(deceptiveEntityLink.visibleUrl()).isEqualTo("https://sso.trusted-corp.example/login");
        assertThat(deceptiveEntityLink.displayHost()).isEqualTo("sso.trusted-corp.example");

        ExtractedLink credLink = res10.extractedLinks().stream()
                .filter(l -> "cred-spoof.phish-stage.example".equals(l.targetHost()))
                .findFirst().orElseThrow();
        assertThat(credLink.embeddedCredentials()).isTrue();
        assertThat(credLink.defangedUrl()).contains("sso[.]trusted-corp[.]example:[REDACTED]@cred-spoof[.]phish-stage[.]example");

        ExtractedLink defangedTextLink = res10.extractedLinks().stream()
                .filter(l -> "defanged-c2.phish-stage.example".equals(l.targetHost()))
                .findFirst().orElseThrow();
        assertThat(defangedTextLink.defangedInSource()).isTrue();

        // Untrusted HTML preview has <script> completely stripped
        assertThat(res10.htmlBodyPreview()).doesNotContainIgnoringCase("<script");
        assertThat(findingIds(res10)).contains("LNK-DECEPTIVE-01", "LNK-CREDENTIAL-01", "CNT-HTML-SCRIPT", "CNT-HTML-FORM", "CNT-HTML-PASSWORD");

        // 11: Raw Cyrillic Unicode IDN & Punycode homographs in From and links
        AnalysisResult res11 = deterministicWorkbench.analyze(loadCorpusArtifact("11-idn-punycode-homograph.eml"), false);
        assertThat(findingIds(res11)).contains(
                "IDN-PUNY-FROM",
                "LNK-PUNY-xn--pple-security-v1k.example",
                "LNK-PUNY-xn--icrosoft-sso-dfk.example"
        );
        ExtractedLink rawUnicodeIdnLink = res11.extractedLinks().stream()
                .filter(l -> "xn--icrosoft-sso-dfk.example".equals(l.targetHost()))
                .findFirst().orElseThrow();
        assertThat(rawUnicodeIdnLink.punycodeHost()).isTrue();
        assertThat(rawUnicodeIdnLink.decodedHost()).isEqualTo("\u043Cicrosoft-sso.example");

        // 12: Malformed headers (duplicate From, obsolete WSP, comment spoofing, bottom-injected AR, invalid SPF token, temperror DKIM, missing Message-ID)
        AnalysisResult res12 = deterministicWorkbench.analyze(loadCorpusArtifact("12-malformed-headers.eml"), false);
        assertThat(findingIds(res12)).contains("IDN-MULTI-FROM", "IDN-MSGID-01", "AUTH-SPF");
        assertThat(res12.authenticationResults().spf().standardizedState()).isEqualTo(AuthState.INVALID);
        assertThat(res12.authenticationResults().dkim().standardizedState()).isEqualTo(AuthState.TEMPERROR);
        // dkim=temperror MUST NOT produce a failure finding!
        assertThat(findingIds(res12)).doesNotContain("AUTH-DKIM");
        assertThat(res12.authenticationResults().layerSummary().independentVerification().dmarc()).isEqualTo(AuthState.INVALID);
    }

    // =========================================================================
    // SECTION 6: THREAT-INTELLIGENCE PROVENANCE, CACHE FRESHNESS & NON-CACHING OF FAILURES
    // =========================================================================

    @Test
    void threatIntelServicesRecordProvenanceCacheValidResultsAndNeverCacheTimeoutsOrTreatUnavailableAsClean() {
        final boolean[] failFirstCall = {true};
        VirusTotalService vt = new VirusTotalService("vt-key", objectMapper, (url, key) -> {
            if (failFirstCall[0]) {
                throw new SocketTimeoutException("Simulated VT read timeout");
            }
            return new VirusTotalService.RawHttpReply(404, "");
        });

        String hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        // 1st call times out -> TIMEOUT (never CLEAN, and never cached!)
        VirusTotalResult r1 = vt.checkFileHash(hash, false);
        assertThat(r1.lookupStatus()).isEqualTo(LookupStatus.TIMEOUT);
        assertThat(r1.cached()).isFalse();

        // 2nd call succeeds with HTTP 404 -> NO_RESULT (proves the 1st timeout was NOT cached, and 404 is NO_RESULT, not CLEAN!)
        failFirstCall[0] = false;
        VirusTotalResult r2 = vt.checkFileHash(hash, false);
        assertThat(r2.lookupStatus()).isEqualTo(LookupStatus.NO_RESULT);
        assertThat(r2.cached()).isFalse();
        assertThat(r2.cacheTtlSeconds()).isEqualTo(300L);

        // 3rd call hits the 300s local cache -> cached=true with remaining TTL
        VirusTotalResult r3 = vt.checkFileHash(hash, false);
        assertThat(r3.lookupStatus()).isEqualTo(LookupStatus.NO_RESULT);
        assertThat(r3.cached()).isTrue();
        assertThat(r3.cacheTtlSeconds()).isBetween(1L, 300L);

        // Disabled / unconfigured services report DISABLED (never CLEAN)
        VirusTotalService unconfiguredVt = new VirusTotalService("", objectMapper);
        assertThat(unconfiguredVt.checkIp("93.184.216.10", false).lookupStatus()).isEqualTo(LookupStatus.DISABLED);
        AbuseIpDbService unconfiguredAbuse = new AbuseIpDbService("", objectMapper);
        assertThat(unconfiguredAbuse.checkIp("93.184.216.10", false).lookupStatus()).isEqualTo(LookupStatus.DISABLED);

        // URLhaus unlisted URL reports NO_RESULT (never claiming a destination is verified CLEAN)
        UrlHausService uh = new UrlHausService(objectMapper, true, (ep, body) ->
                new UrlHausService.RawHttpReply(200, "{\"query_status\":\"no_results\"}"));
        UrlHausResult uh1 = uh.checkUrl("https://unknown-destination.example/login", false);
        assertThat(uh1.lookupStatus()).isEqualTo(LookupStatus.NO_RESULT);
        assertThat(uh1.cached()).isFalse();
        UrlHausResult uh2 = uh.checkUrl("https://unknown-destination.example/login", false);
        assertThat(uh2.cached()).isTrue();
    }

    // =========================================================================
    // OFFLINE MOCK BUILDERS
    // =========================================================================

    private EmlHeaderParserService buildAllTimeoutWorkbench() {
        DnsForensicsService timeoutDns = new DnsForensicsService((host, type) -> {
            throw new SocketTimeoutException("Simulated DNS UDP/53 timeout");
        }, true);

        VirusTotalService timeoutVt = new VirusTotalService("vt-key", objectMapper, (url, key) -> {
            throw new SocketTimeoutException("Simulated VT timeout");
        });
        AbuseIpDbService timeoutAbuse = new AbuseIpDbService("abuse-key", objectMapper, (url, key) -> {
            throw new SocketTimeoutException("Simulated AbuseIPDB timeout");
        });
        UrlHausService timeoutUrlHaus = new UrlHausService(objectMapper, true, (ep, form) -> {
            throw new SocketTimeoutException("Simulated URLhaus timeout");
        });
        RdapService timeoutRdap = createMockRdapService(0, null, true);

        IpEnrichmentService timeoutIp = new IpEnrichmentService(objectMapper, timeoutDns, timeoutVt, timeoutAbuse, true) {
            @Override
            public com.eml.analyzer.model.IpEnrichment enrich(com.eml.analyzer.model.IpEntry entry, boolean airGapped) {
                if (entry.internal() || airGapped) return super.enrich(entry, airGapped);
                return new com.eml.analyzer.model.IpEnrichment(
                        entry.ip(), entry.version(), false,
                        "TIMEOUT", "N/A", "--", "Timed out", "N/A", "Timed out", false,
                        timeoutDns.checkSpamhausZen(entry.ip(), false),
                        timeoutVt.checkIp(entry.ip(), false),
                        timeoutAbuse.checkIp(entry.ip(), false)
                );
            }
        };

        return new EmlHeaderParserService(
                exportService, timeoutDns, timeoutIp, timeoutRdap, timeoutUrlHaus, timeoutVt, timeoutAbuse,
                bodyParser, authAnalyzer, routingAnalyzer, riskScoringService, caseService
        );
    }

    private RdapService createMockRdapService(int httpStatus, String jsonPayload, boolean throwTimeout) {
        SsrfSafeUrlChecker.DnsResolver fakeDns = host -> new InetAddress[]{
                InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 50})
        };
        SsrfSafeUrlChecker.SocketConnector fakeConn = (addr, port, timeoutMs) -> {
            if (throwTimeout) {
                throw new SocketTimeoutException("Simulated RDAP socket timeout");
            }
            byte[] bodyBytes = (jsonPayload != null ? jsonPayload : "").getBytes(StandardCharsets.UTF_8);
            String rawHttp = "HTTP/1.1 " + httpStatus + " OK\r\n"
                    + "Content-Type: application/rdap+json\r\n"
                    + "Content-Length: " + bodyBytes.length + "\r\n"
                    + "Connection: close\r\n\r\n"
                    + (jsonPayload != null ? jsonPayload : "");
            return new InMemoryMockSocket(rawHttp.getBytes(StandardCharsets.UTF_8));
        };
        SSLSocketFactory passthroughTls = new PassthroughMockSslSocketFactory();
        SsrfSafeUrlChecker mockChecker = new SsrfSafeUrlChecker(fakeDns, fakeConn, passthroughTls);
        return new RdapService(objectMapper, mockChecker, true);
    }

    private static final class InMemoryMockSocket extends Socket {
        private final ByteArrayInputStream in;
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        InMemoryMockSocket(byte[] responseBytes) {
            this.in = new ByteArrayInputStream(responseBytes);
        }

        @Override public InputStream getInputStream() { return in; }
        @Override public OutputStream getOutputStream() { return out; }
        @Override public boolean isConnected() { return true; }
    }

    private static final class PassthroughMockSslSocketFactory extends SSLSocketFactory {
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
    }
}
