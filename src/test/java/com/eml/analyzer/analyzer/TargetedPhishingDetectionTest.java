package com.eml.analyzer.analyzer;

import com.eml.analyzer.analyzer.PhishingContentAnalyzer.BillingLureMatch;
import com.eml.analyzer.analyzer.PhishingContentAnalyzer.BrandImpersonationMatch;
import com.eml.analyzer.analyzer.PhishingContentAnalyzer.PhishingContentSignals;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuthState;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.model.RiskAssessment.ScoreContribution;
import com.eml.analyzer.security.ArchiveSafetyGuard;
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
import com.eml.analyzer.util.DomainUtils;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Regression suite for targeted phishing detectors: ATT-MOBILECONFIG, CNT-BRAND-IMPERSONATION, CNT-BILLING-LURE.
 * Fully offline and deterministic (air-gapped pipeline, DNS/TI disabled, synthetic fixtures only).
 */
class TargetedPhishingDetectionTest {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final DnsForensicsService offlineDns = new DnsForensicsService(false);
    private final VirusTotalService disabledVt = new VirusTotalService("", objectMapper);
    private final AbuseIpDbService disabledAbuse = new AbuseIpDbService("", objectMapper);
    private final IpEnrichmentService offlineIp = new IpEnrichmentService(objectMapper, offlineDns, disabledVt, disabledAbuse, false);
    private final RdapService offlineRdap = new RdapService(objectMapper, false);
    private final UrlHausService offlineUrlHaus = new UrlHausService(objectMapper, false);
    private final BodyAndAttachmentParserService bodyParser = new BodyAndAttachmentParserService(new ArchiveSafetyGuard());
    private final RiskScoringService riskService = new RiskScoringService(new EvidenceCorrelationService());
    private final ReportExportService exportService = new ReportExportService(objectMapper);
    private final PhishingContentAnalyzer analyzer = new PhishingContentAnalyzer();

    @TempDir
    Path casesTmp;

    private EmlHeaderParserService parser;

    @BeforeEach
    void setUp() {
        parser = new EmlHeaderParserService(
                exportService, offlineDns, offlineIp, offlineRdap, offlineUrlHaus, disabledVt, disabledAbuse,
                bodyParser, new AuthenticationAnalyzer(), new RoutingTimelineAnalyzer(), riskService,
                new CaseManagementService(casesTmp.toString(), objectMapper)
        );
    }

    // ------------------------------------------------------------------ helpers

    private static String fixture(String name) throws Exception {
        try (InputStream in = TargetedPhishingDetectionTest.class.getResourceAsStream("/samples/targeted/" + name)) {
            assertThat(in).as("fixture " + name).isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private AnalysisResult analyze(String eml) {
        return parser.analyze(eml, "synthetic.eml", true);
    }

    private static List<String> ids(AnalysisResult r) {
        return r.findings().stream().map(Finding::id).toList();
    }

    private static Optional<Finding> finding(AnalysisResult r, String id) {
        return r.findings().stream().filter(f -> f.id().equals(id)).findFirst();
    }

    private static List<ScoreContribution> contributions(AnalysisResult r, String id) {
        return r.riskAssessment().scoreBreakdown().stream().filter(c -> c.findingId().equals(id)).toList();
    }

    private static String eml(String from, String returnPath, String replyTo, String authResults,
                              String subject, String body) {
        StringBuilder sb = new StringBuilder();
        if (returnPath != null) sb.append("Return-Path: <").append(returnPath).append(">\n");
        sb.append("Received: from relay.example.net (relay.example.net [93.184.216.50])\n")
                .append("    by mx.recipient.example with ESMTPS id SYNTH;\n")
                .append("    Tue, 15 Dec 2026 11:00:05 +0000\n");
        if (authResults != null) sb.append("Authentication-Results: mx.recipient.example; ").append(authResults).append("\n");
        sb.append("From: ").append(from).append("\n");
        if (replyTo != null) sb.append("Reply-To: ").append(replyTo).append("\n");
        String fromDomain = DomainUtils.parseAddress(from).domain();
        sb.append("To: analyst@recipient.example\n")
                .append("Subject: ").append(subject).append("\n")
                .append("Date: Tue, 15 Dec 2026 11:00:00 +0000\n")
                .append("Message-ID: <synthetic-test@").append(fromDomain).append(">\n")
                .append("MIME-Version: 1.0\n")
                .append("Content-Type: text/plain; charset=\"UTF-8\"\n\n")
                .append(body).append("\n");
        return sb.toString();
    }

    private static PhishingContentSignals text(String body) {
        return new PhishingContentSignals("", body, "", List.of(), List.of());
    }

    private static AttachmentInfo att(String name) {
        return new AttachmentInfo(name, "application/octet-stream", 10, "00".repeat(32),
                false, false, false, false, false, "", null, null);
    }

    // ------------------------------------------------------------------ Scenario A / B

    @Test
    void scenarioA_microsoftImpersonationWithMobileConfigEscalatesToHigh() throws Exception {
        AnalysisResult r = analyze(fixture("scenario-a-microsoft-mobileconfig-impersonation.eml"));

        assertThat(ids(r)).contains("ATT-MOBILECONFIG", "CNT-BRAND-IMPERSONATION", "CNT-BILLING-LURE");

        Finding mc = finding(r, "ATT-MOBILECONFIG").orElseThrow();
        assertThat(mc.category()).isEqualTo("ATTACHMENTS");
        assertThat(mc.severity()).isEqualTo("HIGH");
        assertThat(mc.baseWeight()).isBetween(30, 40);
        assertThat(mc.description()).contains("Microsoft_Exchange_Sync.mobileconfig")
                .contains("mail").contains("calendar").contains("contact").contains("network")
                .contains("certificate").contains("account");
        assertThat(mc.recommendation()).contains("Do not install the profile unless its origin and contents have been independently verified");
        // Generic high-risk extension finding is suppressed (no double scoring of the same indicator)
        assertThat(ids(r)).noneMatch(id -> id.startsWith("ATT-SUSP-"));

        Finding brand = finding(r, "CNT-BRAND-IMPERSONATION").orElseThrow();
        assertThat(brand.category()).isEqualTo("CONTENT");
        assertThat(brand.severity()).isEqualTo("HIGH");
        assertThat(brand.evidence().get("detectedBrands")).isEqualTo("Microsoft");
        assertThat(brand.evidence().get("registrableFromDomain")).isEqualTo("brighthomedaycare.com");
        assertThat(brand.evidence().get("matchedSurfaces"))
                .contains("HTML body text").contains("plain-text body").contains("image alt text")
                .contains("image filename").contains("attachment filename");
        assertThat(brand.recommendation()).contains("official website");

        Finding lure = finding(r, "CNT-BILLING-LURE").orElseThrow();
        assertThat(lure.category()).isEqualTo("CONTENT");
        assertThat(lure.severity()).isEqualTo("HIGH");
        assertThat(lure.evidence().get("lurePhrases")).contains("billing information", "payment method", "service terms", "review your billing");
        assertThat(lure.evidence().get("strongInconsistencies")).contains("CNT-BRAND-IMPERSONATION");
        assertThat(lure.evidence().get("contextualWeaknesses")).contains("bestguesspass");

        // BESTGUESSPASS is preserved raw but never standardized as PASS
        assertThat(r.authenticationResults().dmarc().status()).isEqualToIgnoringCase("bestguesspass");
        assertThat(r.authenticationResults().dmarc().standardizedState()).isNotEqualTo(AuthState.PASS);

        // Scoring: explainable contributions, content diminishing returns, escalation out of LOW
        assertThat(contributions(r, "ATT-MOBILECONFIG")).singleElement().satisfies(c -> {
            assertThat(c.category()).isEqualTo("Attachments");
            assertThat(c.appliedWeight()).isEqualTo(34);
        });
        assertThat(contributions(r, "CNT-BRAND-IMPERSONATION")).singleElement()
                .satisfies(c -> assertThat(c.appliedWeight()).isEqualTo(24));
        assertThat(contributions(r, "CNT-BILLING-LURE")).singleElement()
                .satisfies(c -> assertThat(c.appliedWeight()).isEqualTo(13)); // 20 * 0.65 secondary CONTENT signal
        assertThat(r.correlations()).anyMatch(c -> c.correlationId().equals("CORR-MAL-01"));
        assertThat(r.riskScore()).isGreaterThanOrEqualTo(50);
        assertThat(r.riskLevel()).isIn("HIGH", "CRITICAL");
    }

    @Test
    void scenarioB_legitimateMicrosoftBillingIsNotEscalated() throws Exception {
        AnalysisResult r = analyze(fixture("scenario-b-legitimate-microsoft-billing.eml"));

        assertThat(ids(r)).doesNotContain("CNT-BRAND-IMPERSONATION", "CNT-BILLING-LURE", "ATT-MOBILECONFIG");
        assertThat(r.riskScore()).isZero();
        assertThat(r.riskLevel()).isEqualTo("LOW");
    }

    // ------------------------------------------------------------------ ATT-MOBILECONFIG

    @ParameterizedTest
    @ValueSource(strings = {"profile.mobileconfig", "Setup.MOBILECONFIG", "Mail.MobileConfig", "vpn.mobileconfig "})
    void mobileConfigSuffixIsCaseInsensitive(String name) {
        assertThat(PhishingContentAnalyzer.isMobileConfigFilename(name)).isTrue();
        assertThat(analyzer.detectMobileConfig(List.of(att(name)))).isPresent();
    }

    @ParameterizedTest
    @ValueSource(strings = {"invoice.pdf", "notes.txt", "app.config", "profile.mobileconfig.txt", "mobileconfig", "readme.mobileconfigx"})
    void unrelatedExtensionsDoNotTriggerMobileConfig(String name) {
        assertThat(PhishingContentAnalyzer.isMobileConfigFilename(name)).isFalse();
        assertThat(analyzer.detectMobileConfig(List.of(att(name)))).isEmpty();
    }

    @Test
    void mobileConfigDeclaredAsInlineTextPlainIsStillCapturedAndFlagged() {
        String msg = """
                From: IT Desk <it@corp-helpdesk.example>
                To: analyst@recipient.example
                Subject: Profile
                Date: Tue, 15 Dec 2026 11:00:00 +0000
                Message-ID: <x1@corp-helpdesk.example>
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="B1"

                --B1
                Content-Type: text/plain; charset="UTF-8"

                Please see attached.
                --B1
                Content-Type: text/plain; name="Setup.MobileConfig"
                Content-Disposition: inline

                <?xml version="1.0"?><plist version="1.0"><dict></dict></plist>
                --B1
                Content-Type: text/plain; name="notes.mobileconfig.txt"
                Content-Disposition: attachment; filename="notes.mobileconfig.txt"

                harmless text
                --B1--
                """;
        AnalysisResult r = analyze(msg);
        assertThat(r.attachments()).extracting(AttachmentInfo::filename).contains("Setup.MobileConfig");
        Finding mc = finding(r, "ATT-MOBILECONFIG").orElseThrow();
        assertThat(mc.description()).contains("Setup.MobileConfig").doesNotContain("notes.mobileconfig.txt");
        assertThat(ids(r).stream().filter(id -> id.equals("ATT-MOBILECONFIG"))).hasSize(1);
    }

    // ------------------------------------------------------------------ CNT-BRAND-IMPERSONATION

    @ParameterizedTest
    @ValueSource(strings = {
            "Fresh pineapple delivered to the office coffee corner.",
            "The applet failed to load; check microsoftware docs.",
            "Amazonian rainforest tour; tracking code dhl2026x.",
            "Live outlook for the office: prime weather ahead."
    })
    void brandMatchingIgnoresArbitrarySubstrings(String body) {
        assertThat(analyzer.detectBrandReferences(text(body), List.of())).isEmpty();
        assertThat(analyzer.detectBrandImpersonation(text(body), List.of(),
                DomainUtils.parseAddress("x@unrelated.example"))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "alerts@mail.billing.microsoft.com", "notify@alerts.office.com", "id@id.apple.com",
            "service@notify.paypal.com", "track@shipment.dhl.de", "no-reply@accounts.google.com",
            "ship@marketplace.amazon.co.uk", "info@mailer.netflix.com"
    })
    void officialSubdomainsAreNotFlagged(String sender) {
        String body = "Microsoft Apple PayPal Google Amazon Netflix DHL account notice.";
        assertThat(analyzer.detectBrandImpersonation(text(body), List.of(), DomainUtils.parseAddress(sender))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "security@microsoft-security.example", "support@paypal-update.com", "alert@xn--mcrosoft-c2a.com",
            "alert@m\u00edcrosoft.com", "billing@microsoft.com.attacker.example", "notice@brighthomedaycare.com"
    })
    void lookalikeAndIdnDomainsAreFlagged(String sender) {
        String body = "Your Microsoft and PayPal account requires attention.";
        Optional<BrandImpersonationMatch> m = analyzer.detectBrandImpersonation(text(body), List.of(), DomainUtils.parseAddress(sender));
        assertThat(m).isPresent();
        assertThat(m.get().registrableFromDomain()).doesNotContain("\u00ed");
    }

    @Test
    void brandDetectedOnEveryRequiredSurface() {
        var from = DomainUtils.parseAddress("x@unrelated.example");
        assertThat(analyzer.detectBrandImpersonation(new PhishingContentSignals("", "", "Sign in to Netflix", List.of(), List.of()), List.of(), from)).isPresent();
        assertThat(analyzer.detectBrandImpersonation(new PhishingContentSignals("", "Your DHL parcel", "", List.of(), List.of()), List.of(), from)).isPresent();
        assertThat(analyzer.detectBrandImpersonation(new PhishingContentSignals("", "", "", List.of("PayPal logo"), List.of()), List.of(), from)).isPresent();
        assertThat(analyzer.detectBrandImpersonation(new PhishingContentSignals("", "", "", List.of(), List.of("amazon_banner.png")), List.of(), from)).isPresent();
        assertThat(analyzer.detectBrandImpersonation(PhishingContentSignals.empty(), List.of(att("Apple_ID_Verify.pdf")), from)).isPresent();
    }

    @Test
    void emailAddressesInBodyAndDisplayNameDoNotCreateBrandReferences() {
        String body = "Contact me at someone@microsoft.com or reply to user@gmail.com.";
        assertThat(analyzer.detectBrandReferences(text(body), List.of())).isEmpty();

        String msg = eml("\"Microsoft Security\" <alerts@plain-sender.example>", "alerts@plain-sender.example", null,
                null, "Hello", "A plain note without any brand mention.");
        assertThat(ids(analyze(msg))).doesNotContain("CNT-BRAND-IMPERSONATION");
    }

    // ------------------------------------------------------------------ CNT-BILLING-LURE

    @Test
    void fromReplyToMismatchCorroboratesLureEvenForOfficialFromDomain() {
        String msg = eml("Microsoft <billing@microsoft.com>", "billing@microsoft.com", "Billing <desk@billing-desk.top>",
                "spf=pass smtp.mailfrom=microsoft.com; dkim=pass header.d=microsoft.com; dmarc=pass header.from=microsoft.com",
                "Microsoft billing", "Microsoft: please update your payment method to keep your subscription.");
        AnalysisResult r = analyze(msg);
        assertThat(ids(r)).doesNotContain("CNT-BRAND-IMPERSONATION");
        Finding lure = finding(r, "CNT-BILLING-LURE").orElseThrow();
        assertThat(lure.severity()).isEqualTo("HIGH");
        assertThat(lure.evidence().get("strongInconsistencies")).contains("From vs Reply-To");
    }

    @Test
    void fromReturnPathMismatchCorroboratesLure() {
        String msg = eml("Microsoft <billing@microsoft.com>", "bounce@mailer-relay.example", null,
                "spf=pass smtp.mailfrom=mailer-relay.example; dkim=pass header.d=microsoft.com; dmarc=pass header.from=microsoft.com",
                "Notice", "Your account suspended pending review of your billing information.");
        Finding lure = finding(analyze(msg), "CNT-BILLING-LURE").orElseThrow();
        assertThat(lure.severity()).isEqualTo("HIGH");
        assertThat(lure.evidence().get("strongInconsistencies")).contains("From vs Return-Path");
    }

    @Test
    void returnPathWithinSameBrandAllowlistDoesNotCorroborate() {
        String msg = eml("Microsoft <billing@microsoft.com>", "bounce@outlook.com", null,
                "spf=pass smtp.mailfrom=outlook.com; dkim=pass header.d=microsoft.com; dmarc=pass header.from=microsoft.com",
                "Receipt", "Microsoft 365: review your billing information and payment method in your account.");
        assertThat(ids(analyze(msg))).doesNotContain("CNT-BILLING-LURE", "CNT-BRAND-IMPERSONATION");
    }

    @Test
    void missingAuthenticationIsContextualOnlyAndNeverReportedAsPass() {
        String msg = eml("Accounts <accounts@streamhub-billing.example>", "accounts@streamhub-billing.example", null,
                null, "Account notice", "Your account suspended. Update your payment details today.");
        AnalysisResult r = analyze(msg);
        Finding lure = finding(r, "CNT-BILLING-LURE").orElseThrow();
        assertThat(lure.severity()).isEqualTo("MEDIUM");
        assertThat(lure.baseWeight()).isEqualTo(14);
        assertThat(lure.evidence().get("strongInconsistencies")).isEqualTo("none");
        assertThat(r.authenticationResults().dmarc().standardizedState()).isNotEqualTo(AuthState.PASS);
        assertThat(r.authenticationResults().spf().standardizedState()).isNotEqualTo(AuthState.PASS);
    }

    @Test
    void dmarcNoneReportedByMtaIsContextualWeakness() {
        String msg = eml("Accounts <accounts@streamhub-billing.example>", "accounts@streamhub-billing.example", null,
                "spf=pass smtp.mailfrom=streamhub-billing.example; dkim=pass header.d=streamhub-billing.example; dmarc=none header.from=streamhub-billing.example",
                "Account notice", "Please review your billing details to avoid service interruption.");
        Finding lure = finding(analyze(msg), "CNT-BILLING-LURE").orElseThrow();
        assertThat(lure.severity()).isEqualTo("MEDIUM");
        assertThat(lure.evidence().get("contextualWeaknesses")).contains("dmarc=none");
    }

    @Test
    void isolatedBillingWordsDoNotTrigger() {
        PhishingContentSignals s = text("Billing team here. Payment received. Your account is fine.");
        assertThat(analyzer.detectLurePhrases(s)).isEmpty();
        String msg = eml("Accounts <accounts@streamhub-billing.example>", "accounts@reply-elsewhere.example", null,
                null, "Billing", "Billing team here. Payment received. Your account is fine.");
        assertThat(ids(analyze(msg))).doesNotContain("CNT-BILLING-LURE");
    }

    @Test
    void lureWithoutAnyInconsistencyFromOfficialDomainOfflineDoesNotTrigger() {
        Optional<BillingLureMatch> m = analyzer.detectBillingLure(
                text("Microsoft: review your billing information and payment method."),
                DomainUtils.parseAddress("billing@microsoft.com"), List.of(), null, List.of(), null,
                Optional.empty(), List.of());
        assertThat(m).isEmpty();
    }

    @Test
    void multipleBrandsAndPhrasesProduceSingleConsolidatedFindings() {
        String msg = eml("Support <help@multi-brand-alerts.example>", "help@multi-brand-alerts.example", "Desk <desk@other-desk.example>",
                "spf=fail smtp.mailfrom=multi-brand-alerts.example; dkim=none; dmarc=fail header.from=multi-brand-alerts.example",
                "Microsoft / PayPal / Apple / Netflix account suspended",
                "Microsoft, PayPal, Apple, Netflix and Amazon: account suspended. Update your payment method, "
                        + "review your billing information, accept the updated service terms, verify your billing details "
                        + "to avoid service interruption.");
        AnalysisResult r = analyze(msg);
        assertThat(ids(r).stream().filter("CNT-BRAND-IMPERSONATION"::equals)).hasSize(1);
        assertThat(ids(r).stream().filter("CNT-BILLING-LURE"::equals)).hasSize(1);
        assertThat(contributions(r, "CNT-BRAND-IMPERSONATION")).hasSize(1);
        assertThat(contributions(r, "CNT-BILLING-LURE")).hasSize(1);
        assertThat(finding(r, "CNT-BRAND-IMPERSONATION").orElseThrow().evidence().get("detectedBrands"))
                .contains("Microsoft", "Apple", "PayPal", "Amazon", "Netflix");
        // Content category raw score is capped at 100 and applied weights use diminishing returns
        assertThat(r.riskAssessment().categoryScores().get("Content")).isLessThanOrEqualTo(100);
        assertThat(r.riskScore()).isLessThanOrEqualTo(100);
    }
}
