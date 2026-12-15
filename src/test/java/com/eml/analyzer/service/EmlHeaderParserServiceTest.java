package com.eml.analyzer.service;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.analyzer.AuthenticationAnalyzer;
import com.eml.analyzer.analyzer.RoutingTimelineAnalyzer;
import com.eml.analyzer.model.BatchCorrelationResult;
import com.eml.analyzer.model.CaseRecord;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.security.ArchiveSafetyGuard;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;

class EmlHeaderParserServiceTest {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final DnsForensicsService offlineDns = new DnsForensicsService(false);
    private final VirusTotalService disabledVt = new VirusTotalService("", objectMapper);
    private final AbuseIpDbService disabledAbuse = new AbuseIpDbService("", objectMapper);
    private final IpEnrichmentService offlineIp = new IpEnrichmentService(objectMapper, offlineDns, disabledVt, disabledAbuse, false);
    private final RdapService offlineRdap = new RdapService(objectMapper, false);
    private final UrlHausService offlineUrlHaus = new UrlHausService(objectMapper, false);
    private final ArchiveSafetyGuard archiveGuard = new ArchiveSafetyGuard();
    private final BodyAndAttachmentParserService bodyParser = new BodyAndAttachmentParserService(archiveGuard);
    private final EvidenceCorrelationService correlationService = new EvidenceCorrelationService();
    private final RiskScoringService riskService = new RiskScoringService(correlationService);
    private final ReportExportService exportService = new ReportExportService(objectMapper);
    private final BatchCorrelationService batchService = new BatchCorrelationService();
    private final AuthenticationAnalyzer authAnalyzer = new AuthenticationAnalyzer();
    private final RoutingTimelineAnalyzer routingAnalyzer = new RoutingTimelineAnalyzer();

    @TempDir
    Path casesTmp;

    private CaseManagementService caseService;
    private EmlHeaderParserService parserService;

    @BeforeEach
    void setUp() {
        caseService = new CaseManagementService(casesTmp.toString(), objectMapper);
        parserService = new EmlHeaderParserService(
                exportService, offlineDns, offlineIp, offlineRdap, offlineUrlHaus, disabledVt, disabledAbuse,
                bodyParser, authAnalyzer, routingAnalyzer, riskService, caseService
        );
    }

    private static List<String> findingIds(AnalysisResult r) {
        return r.findings().stream().map(Finding::id).toList();
    }

    @Test
    void shouldDetectDomainSpoofingFakeReplyMultipartMismatchObfuscationPixelsAndExportStix() throws Exception {
        String phishingEml = """
                Return-Path: <bounce-9942@mail-secure-verify.xyz>
                Received: from mail-relay-eu.outbound-mx.net ([91.214.124.83])
                    by mx01.target-company.rs with ESMTPS id 8A2F1C4091;
                    Sun, 06 Dec 2026 20:15:42 +0100 (CET)
                Received: from srv-47.bulkmailer-host.ru ([185.220.101.47])
                    by mail-relay-eu.outbound-mx.net with ESMTP id 4X99B201;
                    Sun, 06 Dec 2026 20:15:35 +0100 (CET)
                Authentication-Results: mx01.target-company.rs;
                    spf=fail smtp.mailfrom=bounce-9942@mail-secure-verify.xyz;
                    dkim=fail header.d=microsoft.com;
                    dmarc=fail header.from=microsoft.com
                From: "Microsoft Account Security" <security-alert@microsoft.com>
                Reply-To: "Account Verification Desk" <verify@account-recovery-help.top>
                To: zaposleni@target-company.rs
                Subject: Re: Urgent Account Verification Required
                Date: Sun, 06 Dec 2026 20:15:30 +0100
                Message-ID: <9942-alert@mail-secure-verify.xyz>
                X-Mailer: PHPMailer 6.8.1
                MIME-Version: 1.0
                Content-Type: multipart/alternative; boundary="ALTBND"

                --ALTBND
                Content-Type: text/plain; charset="UTF-8"

                Hello, this is a benign quarterly newsletter about office coffee machines and garden plants.
                --ALTBND
                Content-Type: text/html; charset="UTF-8"

                <html><body>
                <p>Immediate password reset required for corporate mailbox access.</p>
                <a href="https://evil-login.xyz/auth">https://account.microsoft.com/verify</a>
                <form action="https://evil-login.xyz/post"><input type="password" name="pw"></form>
                <span style="font-size:0px;display:none">hidden filler</span>
                <img src="https://track.mail-secure-verify.xyz/px.gif" width="1" height="1" style="display:none">
                </body></html>
                --ALTBND--
                """;

        AnalysisResult result = parserService.analyze(phishingEml, "phishing.eml", true);

        assertThat(result.airGapped()).isTrue();
        assertThat(result.vtEnabled()).isFalse();
        assertThat(result.abuseIpDbEnabled()).isFalse();
        assertThat(result.hasDomainMismatch()).isTrue();
        assertThat(result.fakeReplyThread()).isTrue();
        assertThat(result.multipartMismatch()).isTrue();
        assertThat(result.riskScore()).isEqualTo(100);
        assertThat(result.riskLevel()).isEqualTo("CRITICAL");
        assertThat(result.categoryScores()).containsKeys("Identity", "Authentication", "Infrastructure", "Content", "Links", "Attachments");
        assertThat(result.riskAssessment().automatedVerdict()).isEqualTo("LIKELY_MALICIOUS");
        assertThat(result.socVerdict()).contains("LIKELY_MALICIOUS");
        assertThat(result.timeline()).isNotEmpty();
        assertThat(result.iocGraph().nodes()).isNotEmpty();
        assertThat(findingIds(result)).contains("CNT-HTML-FORM", "CNT-HTML-PASSWORD", "LNK-DECEPTIVE-01", "IDN-THREAD-01");

        // Case persisted locally (metadata only, no raw body)
        CaseRecord saved = caseService.getCase(result.caseId()).orElseThrow();
        assertThat(saved.artifactSha256()).isEqualTo(result.sha256());
        assertThat(saved.investigationStatus()).isEqualTo("OPEN");
        assertThat(result.mitreTechniques()).extracting("id")
                .contains("T1036.005", "T1566.002", "T1598", "T1027");
        assertThat(result.trackingPixels()).hasSize(1);
        assertThat(result.htmlFindings()).extracting("code")
                .contains("HTML-FORM", "HTML-PASSWORD", "HTML-HIDDEN-TEXT");
        assertThat(result.extractedLinks().get(0).deceptiveMismatch()).isTrue();
        assertThat(result.extractedLinks().get(0).defangedUrl()).isEqualTo("hxxps://evil-login[.]xyz/auth");

        // Verify STIX 2.1 JSON validity
        JsonNode stix = objectMapper.readTree(result.stixBundleJson());
        assertThat(stix.path("type").asText()).isEqualTo("bundle");
        assertThat(stix.path("objects").isArray()).isTrue();
        assertThat(stix.path("objects").size()).isGreaterThanOrEqualTo(5);
    }

    @Test
    void shouldDetectRtloUnicodeOverrideInAttachmentFilename() {
        String rtloFilename = "Invoice_\u202Efdp.exe";
        String eml = """
                From: billing@vendor.com
                To: finance@company.rs
                Subject: Invoice attached
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="RTLO_BND"

                --RTLO_BND
                Content-Type: text/plain

                Please review attached invoice.
                --RTLO_BND
                Content-Type: application/octet-stream; name="%s"
                Content-Transfer-Encoding: base64
                Content-Disposition: attachment; filename="%s"

                TVqQAAMAAAAEAAAA
                --RTLO_BND--
                """.formatted(rtloFilename, rtloFilename);

        AnalysisResult result = parserService.analyze(eml, "rtlo-test.eml", true);

        assertThat(result.attachments()).hasSize(1);
        assertThat(result.attachments().get(0).rtloDetected()).isTrue();
        assertThat(findingIds(result)).contains("ATT-RTLO-1");
        assertThat(result.mitreTechniques()).extracting("id").contains("T1036.002", "T1566.001");
    }

    @Test
    void shouldDetectClockSkewAcrossReceivedHops() {
        // Hop 2 (top, later in delivery) has timestamp 10 minutes EARLIER than Hop 1 (bottom, origin) -> negative delay -600s -> CLOCK_SKEW!
        String skewEml = """
                Received: from relay2.example.net ([203.0.113.20])
                    by mx.company.rs with ESMTP id 222;
                    Sun, 06 Dec 2026 20:05:00 +0100
                Received: from origin.example.com ([198.51.100.10])
                    by relay2.example.net with ESMTP id 111;
                    Sun, 06 Dec 2026 20:15:00 +0100
                From: sender@example.com
                To: user@company.rs
                Subject: Timestamp skew test
                """;

        AnalysisResult result = parserService.analyze(skewEml, "skew.eml", true);

        assertThat(result.receivedHops()).hasSize(2);
        assertThat(result.receivedHops().get(1).clockSkewDetected()).isTrue();
        assertThat(result.receivedHops().get(1).delaySeconds()).isEqualTo(-600L);
        assertThat(findingIds(result)).contains("INF-SKEW-HOP2");
        assertThat(result.mitreTechniques()).extracting("id").contains("T1070.006");
    }

    @Test
    void shouldDetectQuishingQrCodePayloadWithZxing() throws Exception {
        QRCodeWriter qrWriter = new QRCodeWriter();
        BitMatrix matrix = qrWriter.encode("https://quish-mfa-login.xyz/reset", BarcodeFormat.QR_CODE, 220, 220);
        ByteArrayOutputStream pngOut = new ByteArrayOutputStream();
        MatrixToImageWriter.writeToStream(matrix, "PNG", pngOut);
        String qrBase64 = Base64.getEncoder().encodeToString(pngOut.toByteArray());

        String qrEml = """
                From: it-support@company.com
                To: user@company.com
                Subject: Scan QR code to update MFA
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="QRBND"

                --QRBND
                Content-Type: text/html

                <p>Scan the QR code below:</p><img src="cid:mfa-qr">
                --QRBND
                Content-Type: image/png; name="mfa-qr.png"
                Content-ID: <mfa-qr>
                Content-Transfer-Encoding: base64
                Content-Disposition: inline; filename="mfa-qr.png"

                %s
                --QRBND--
                """.formatted(qrBase64);

        AnalysisResult result = parserService.analyze(qrEml, "quishing.eml", true);

        assertThat(result.qrCodeFindings()).hasSize(1);
        assertThat(result.qrCodeFindings().get(0).rawPayload()).isEqualTo("https://quish-mfa-login.xyz/reset");
        assertThat(result.qrCodeFindings().get(0).defangedPayload()).isEqualTo("hxxps://quish-mfa-login[.]xyz/reset");
        assertThat(findingIds(result)).contains("LNK-QUISH-01");
    }

    @Test
    void shouldBlockZipBombOver10MbLimit() throws Exception {
        // Build an in-memory ZIP containing 11 MB of zeroes (compresses to ~11 KB — classic mini zip bomb!)
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry("bomb.txt"));
            byte[] chunk = new byte[1024 * 1024]; // 1 MB of 0x00
            for (int i = 0; i < 11; i++) {
                zos.write(chunk);
            }
            zos.closeEntry();
        }

        ArchiveSafetyGuard.ArchiveInspectionResult scan = bodyParser.inspectZipSafely(baos.toByteArray());
        assertThat(scan.zipBomb()).isTrue();
    }

    @Test
    void shouldCorrelateSharedIndicatorsAcrossBatchCampaign() {
        String eml1 = """
                Return-Path: <bounce@phish-net.xyz>
                Received: from host1.phish-net.xyz ([185.220.101.47]) by mx.company.rs; Sun, 06 Dec 2026 20:00:00 +0100
                From: hr@company.rs
                To: alice@company.rs
                Subject: Bonus Policy
                X-Mailer: PHPMailer 6.8.1

                Visit https://shared-phish.xyz/claim
                """;
        String eml2 = """
                Return-Path: <bounce@phish-net.xyz>
                Received: from host1.phish-net.xyz ([185.220.101.47]) by mx.company.rs; Sun, 06 Dec 2026 20:02:00 +0100
                From: payroll@company.rs
                To: bob@company.rs
                Subject: Payroll Update
                X-Mailer: PHPMailer 6.8.1

                Visit https://shared-phish.xyz/claim
                """;

        AnalysisResult r1 = parserService.analyze(eml1, "campaign-1.eml", true);
        AnalysisResult r2 = parserService.analyze(eml2, "campaign-2.eml", true);
        BatchCorrelationResult batch = batchService.correlate(List.of(r1, r2));

        assertThat(batch.totalFiles()).isEqualTo(2);
        assertThat(batch.campaignDetected()).isTrue();
        assertThat(batch.sharedIps()).extracting("value").contains("185.220.101.47");
        assertThat(batch.sharedMailers()).extracting("value").contains("PHPMailer 6.8.1");
        assertThat(batch.sharedLinks()).extracting("value").contains("hxxps://shared-phish[.]xyz/claim");
    }
}
