package com.eml.analyzer.service;

import com.eml.analyzer.analyzer.AuthenticationAnalyzer;
import com.eml.analyzer.analyzer.RoutingTimelineAnalyzer;
import com.eml.analyzer.model.AcquisitionMethod;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.AuditChainStatus;
import com.eml.analyzer.model.AuditChainVerificationResult;
import com.eml.analyzer.model.CaseRecord;
import com.eml.analyzer.model.ChainOfCustodyEvent;
import com.eml.analyzer.model.CustodyEventType;
import com.eml.analyzer.model.EvidenceIntegrityStatus;
import com.eml.analyzer.model.EvidenceIntegritySummary;
import com.eml.analyzer.model.EvidenceIntegrityVerificationResult;
import com.eml.analyzer.model.EvidenceProcessingStatus;
import com.eml.analyzer.model.EvidenceRecord;
import com.eml.analyzer.model.EvidenceVerificationSummary;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.security.ArchiveSafetyGuard;
import com.eml.analyzer.service.EvidenceCustodyService.AcquisitionOutcome;
import com.eml.analyzer.service.ReportExportService.GeneratedReportArtifact;
import com.eml.analyzer.util.CustodyHashChain;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Comprehensive offline JUnit 5 test suite for Phase 3:
 * Evidence Acquisition, Original Preservation, Append-Only Chain of Custody,
 * Tamper-Evident SHA-256 Hash Chain, Independent Integrity Verification,
 * Case Association/Reassignment, Non-Circular Report Hashing, Failure Handling, and Restart Persistence.
 */
class EvidenceCustodyAndIntegrityTest {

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
    private final PiiRedactionService piiRedactionService = new PiiRedactionService(exportService);

    @TempDir
    Path dataRoot;

    private Path casesDir;
    private Path reportsDir;
    private Path evidenceDir;

    private EvidenceCustodyService custodyService;
    private EvidenceIntegrityService integrityService;
    private CaseManagementService caseService;
    private EmlHeaderParserService parserService;

    @BeforeEach
    void setUp() {
        casesDir = dataRoot.resolve("cases");
        reportsDir = dataRoot.resolve("reports");
        evidenceDir = dataRoot.resolve("evidence");

        custodyService = new EvidenceCustodyService(evidenceDir.toString(), reportsDir.toString(), objectMapper);
        integrityService = new EvidenceIntegrityService(custodyService);
        caseService = new CaseManagementService(
                casesDir.toString(), reportsDir.toString(), evidenceDir.toString(), objectMapper, custodyService);
        parserService = new EmlHeaderParserService(
                exportService, offlineDns, offlineIp, offlineRdap, offlineUrlHaus, disabledVt, disabledAbuse,
                bodyParser, new AuthenticationAnalyzer(), new RoutingTimelineAnalyzer(), riskService,
                caseService
        );
    }

    private static String sampleEml(String subject, String from, String body) {
        return "Return-Path: <" + from + ">\r\n"
                + "Received: from mail.sender.example ([93.184.216.34])\r\n"
                + "\tby mx.recipient.example with ESMTPS id E1;\r\n"
                + "\tMon, 21 Dec 2026 10:15:00 +0000\r\n"
                + "From: " + from + "\r\n"
                + "To: analyst@recipient.example\r\n"
                + "Subject: " + subject + "\r\n"
                + "Date: Mon, 21 Dec 2026 10:14:55 +0000\r\n"
                + "Message-ID: <msg-1@sender.example>\r\n"
                + "MIME-Version: 1.0\r\n"
                + "Content-Type: text/html; charset=\"UTF-8\"\r\n\r\n"
                + body + "\r\n";
    }

    // =========================================================================
    // A. EVIDENCE ACQUISITION & ORIGINAL PRESERVATION
    // =========================================================================

    @Test
    void acquisitionCalculatesSha256OverExactPreDecodedBytesAndPreservesOriginalUnchanged() throws Exception {
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        raw.write(new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF}); // UTF-8 BOM
        raw.write("From: sender@legacy.example\r\nTo: sec@company.example\r\nSubject: Latin1 ".getBytes(StandardCharsets.US_ASCII));
        raw.write(new byte[]{(byte) 0xE8, (byte) 0xF0}); // Non-UTF-8 octets
        raw.write("\r\nMIME-Version: 1.0\rContent-Type: text/html; charset=\"ISO-8859-1\"\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        raw.write("<html><body><p>Payload</p><script>evil()</script></body></html>\r\n".getBytes(StandardCharsets.US_ASCII));
        byte[] exactBytes = raw.toByteArray();

        String expectedSha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(exactBytes));

        OriginalArtifact artifact = OriginalArtifact.fromUploadedBytes(exactBytes, "suspect-upload.eml", "message/rfc822");
        AnalysisResult result = parserService.analyze(artifact, true);

        assertThat(result.evidenceId()).isNotBlank();
        assertThat(UUID.fromString(result.evidenceId())).isNotNull();
        assertThat(result.sha256()).isEqualTo(expectedSha256);

        EvidenceRecord rec = custodyService.requireEvidence(result.evidenceId());
        assertThat(rec.originalSha256()).isEqualTo(expectedSha256);
        assertThat(rec.originalSizeBytes()).isEqualTo(exactBytes.length);
        assertThat(rec.originalFilename()).isEqualTo("suspect-upload.eml");
        assertThat(rec.acquisitionMethod()).isEqualTo(AcquisitionMethod.FILE_UPLOAD);
        assertThat(rec.byteRepresentation()).isEqualTo(OriginalArtifact.BYTE_REPRESENTATION_RAW_OCTETS);
        assertThat(rec.originalContentType()).isEqualTo("message/rfc822");
        assertThat(rec.processingStatus()).isEqualTo(EvidenceProcessingStatus.ANALYZED);
        assertThat(rec.operatorId()).isNull(); // Never fabricated
        assertThat(rec.acquiredAtUtc()).endsWith("Z");
        assertThat(Instant.parse(rec.acquiredAtUtc())).isNotNull();

        // Verification has NOT been run yet -> statuses must be NOT_VERIFIED
        assertThat(rec.lastIntegrityStatus()).isEqualTo(EvidenceIntegrityStatus.NOT_VERIFIED);
        assertThat(rec.lastAuditChainStatus()).isEqualTo(AuditChainStatus.NOT_VERIFIED);

        // Derived HTML preview stripped <script>, yet preserved bytes on disk remain bit-identical
        assertThat(result.htmlBodyPreview().toLowerCase()).doesNotContain("<script");
        AnalysisResult redacted = piiRedactionService.redact(result);
        assertThat(redacted.piiRedacted()).isTrue();

        byte[] onDisk = Files.readAllBytes(custodyService.resolveObjectPath(result.evidenceId()));
        assertThat(onDisk).isEqualTo(exactBytes);
    }

    @Test
    void rawEmailInputUsesExplicitUtf8ByteRepresentationAndDistinctContentProducesDistinctHashesAndIds() {
        String raw1 = sampleEml("Incident A", "a@sender.example", "<p>Body A</p>");
        String raw2 = sampleEml("Incident B", "b@sender.example", "<p>Body B</p>");

        AnalysisResult r1 = parserService.analyze(OriginalArtifact.fromRawText(raw1, "raw-a.eml"), true);
        AnalysisResult r2 = parserService.analyze(OriginalArtifact.fromRawText(raw2, "raw-b.eml"), true);

        assertThat(r1.evidenceId()).isNotEqualTo(r2.evidenceId());
        assertThat(r1.sha256()).isNotEqualTo(r2.sha256());
        assertThat(r1.sha256()).isEqualTo(EmailHeaderUtils.sha256Hex(raw1.getBytes(StandardCharsets.UTF_8)));

        EvidenceRecord rec1 = custodyService.requireEvidence(r1.evidenceId());
        assertThat(rec1.acquisitionMethod()).isEqualTo(AcquisitionMethod.RAW_EMAIL_INPUT);
        assertThat(rec1.byteRepresentation()).isEqualTo(OriginalArtifact.BYTE_REPRESENTATION_UTF8_TEXT);
    }

    @Test
    void emptyEvidenceSubmissionsAreRejectedWithoutCreatingOrphanRecords() {
        assertThatThrownBy(() -> OriginalArtifact.fromUploadedBytes(new byte[0], "empty.eml"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> OriginalArtifact.fromUploadedBytes(null, "null.eml"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> OriginalArtifact.fromRawText("", "empty-raw.eml"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> OriginalArtifact.fromRawText("   \r\n\t ", "blank-raw.eml"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> custodyService.acquireEvidence(null))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(custodyService.listEvidence()).isEmpty();
    }

    @Test
    void duplicateEvidenceSubmissionRetainsStableEvidenceIdOriginalMetadataAndAppendsAuditEvent() {
        byte[] wireBytes = sampleEml("Duplicate Test", "dup@sender.example", "<p>Same bytes</p>")
                .getBytes(StandardCharsets.UTF_8);

        AcquisitionOutcome first = custodyService.acquireEvidence(
                OriginalArtifact.fromUploadedBytes(wireBytes, "original-capture.eml", "message/rfc822"));
        assertThat(first.deduplicatedExisting()).isFalse();

        String stableId = first.record().evidenceId();
        String originalTimestamp = first.record().acquiredAtUtc();

        AcquisitionOutcome second = custodyService.acquireEvidence(
                OriginalArtifact.fromUploadedBytes(wireBytes, "renamed-copy.eml", "application/octet-stream"));
        assertThat(second.deduplicatedExisting()).isTrue();
        assertThat(second.record().evidenceId()).isEqualTo(stableId);
        assertThat(second.record().originalFilename()).isEqualTo("original-capture.eml");
        assertThat(second.record().acquiredAtUtc()).isEqualTo(originalTimestamp);
        assertThat(custodyService.listEvidence()).hasSize(1);

        List<ChainOfCustodyEvent> events = custodyService.getCustodyEvents(stableId);
        assertThat(events).hasSize(3);
        assertThat(events.get(2).eventType()).isEqualTo(CustodyEventType.EVIDENCE_ACCESSED);
        assertThat(events.get(2).metadata())
                .containsEntry("accessReason", "DUPLICATE_SUBMISSION_DEDUPLICATED")
                .containsEntry("submittedFilename", "renamed-copy.eml");
    }

    // =========================================================================
    // B. AUDIT EVENT MODEL & CANONICAL SERIALIZATION
    // =========================================================================

    @Test
    void canonicalSerializationIsDeterministicAcrossMapOrderingAndUnambiguousOnNullVsEmptyStrings() {
        String evidenceId = UUID.randomUUID().toString();
        Instant fixedTs = Instant.parse("2026-12-21T18:30:00.123456Z");

        Map<String, String> orderA = new LinkedHashMap<>();
        orderA.put("zeta", "last");
        orderA.put("alpha", "first");
        orderA.put("middle", "mid\nwith=delimiters:s(4):fake");

        Map<String, String> orderB = new LinkedHashMap<>();
        orderB.put("middle", "mid\nwith=delimiters:s(4):fake");
        orderB.put("alpha", "first");
        orderB.put("zeta", "last");

        ChainOfCustodyEvent e1 = new ChainOfCustodyEvent(
                "evt-1", 1L, evidenceId, null, CustodyEventType.EVIDENCE_ACQUIRED,
                CustodyHashChain.formatUtc(fixedTs), "Genesis acquisition", orderA,
                CustodyHashChain.GENESIS_HASH, "placeholder", "2.0.0"
        );
        ChainOfCustodyEvent e2 = new ChainOfCustodyEvent(
                "evt-1", 1L, evidenceId, null, CustodyEventType.EVIDENCE_ACQUIRED,
                CustodyHashChain.formatUtc(fixedTs), "Genesis acquisition", orderB,
                CustodyHashChain.GENESIS_HASH, "different-stored-hash-ignored-in-canonical-input", "2.0.0"
        );

        assertThat(CustodyHashChain.canonicalize(e1)).isEqualTo(CustodyHashChain.canonicalize(e2));
        assertThat(CustodyHashChain.calculateEventHash(e1)).isEqualTo(CustodyHashChain.calculateEventHash(e2));

        // Verify null caseId vs "" caseId vs "null" literal caseId produce strictly different hashes
        ChainOfCustodyEvent emptyCase = new ChainOfCustodyEvent(
                "evt-1", 1L, evidenceId, "", CustodyEventType.EVIDENCE_ACQUIRED,
                CustodyHashChain.formatUtc(fixedTs), "Genesis acquisition", Map.of(),
                CustodyHashChain.GENESIS_HASH, "h", "2.0.0"
        );
        ChainOfCustodyEvent literalNullCase = new ChainOfCustodyEvent(
                "evt-1", 1L, evidenceId, "null", CustodyEventType.EVIDENCE_ACQUIRED,
                CustodyHashChain.formatUtc(fixedTs), "Genesis acquisition", Map.of(),
                CustodyHashChain.GENESIS_HASH, "h", "2.0.0"
        );
        ChainOfCustodyEvent actualNullCase = new ChainOfCustodyEvent(
                "evt-1", 1L, evidenceId, null, CustodyEventType.EVIDENCE_ACQUIRED,
                CustodyHashChain.formatUtc(fixedTs), "Genesis acquisition", Map.of(),
                CustodyHashChain.GENESIS_HASH, "h", "2.0.0"
        );

        assertThat(CustodyHashChain.calculateEventHash(actualNullCase))
                .isNotEqualTo(CustodyHashChain.calculateEventHash(emptyCase))
                .isNotEqualTo(CustodyHashChain.calculateEventHash(literalNullCase));
        assertThat(CustodyHashChain.calculateEventHash(emptyCase))
                .isNotEqualTo(CustodyHashChain.calculateEventHash(literalNullCase));
    }

    @Test
    void lifecycleProducesOrderedHashLinkedEventsAndSupportsAppendOnlyCorrectiveEvents() {
        AnalysisResult res = parserService.analyze(
                OriginalArtifact.fromUploadedBytes(
                        sampleEml("Lifecycle", "phish@evil.example", "<p>Urgent</p>").getBytes(StandardCharsets.UTF_8),
                        "lifecycle.eml"),
                true
        );

        List<ChainOfCustodyEvent> chain = custodyService.getCustodyEvents(res.evidenceId());
        assertThat(chain).extracting(ChainOfCustodyEvent::eventType).containsExactly(
                CustodyEventType.EVIDENCE_ACQUIRED,
                CustodyEventType.HASH_CALCULATED,
                CustodyEventType.ANALYSIS_STARTED,
                CustodyEventType.EVIDENCE_ASSOCIATED_WITH_CASE,
                CustodyEventType.REPORT_GENERATED,
                CustodyEventType.ANALYSIS_COMPLETED
        );

        assertThat(chain.get(0).sequenceNumber()).isEqualTo(1L);
        assertThat(chain.get(0).previousEventHash()).isEqualTo(CustodyHashChain.GENESIS_HASH);
        for (int i = 0; i < chain.size(); i++) {
            ChainOfCustodyEvent cur = chain.get(i);
            assertThat(cur.sequenceNumber()).isEqualTo(i + 1L);
            assertThat(cur.eventHash()).isEqualTo(CustodyHashChain.calculateEventHash(cur));
            if (i > 0) {
                assertThat(cur.previousEventHash()).isEqualTo(chain.get(i - 1).eventHash());
            }
        }

        // Append corrective event referencing event #1 without altering historical events
        String firstEventId = chain.get(0).eventId();
        String firstEventHashBefore = chain.get(0).eventHash();
        ChainOfCustodyEvent corrective = custodyService.appendCorrectiveEvent(
                res.evidenceId(),
                firstEventId,
                "Clarified intake ticket identifier from SOC queue",
                Map.of("externalTicket", "INC-2026-8841")
        );
        assertThat(corrective.sequenceNumber()).isEqualTo(7L);
        assertThat(corrective.eventType()).isEqualTo(CustodyEventType.CORRECTIVE_EVENT);
        assertThat(corrective.metadata()).containsEntry("referencedEventId", firstEventId);

        List<ChainOfCustodyEvent> updatedChain = custodyService.getCustodyEvents(res.evidenceId());
        assertThat(updatedChain).hasSize(7);
        assertThat(updatedChain.get(0).eventHash()).isEqualTo(firstEventHashBefore);
        assertThat(integrityService.verifyAuditChain(res.evidenceId()).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_VALID);
    }

    @Test
    void concurrentCustodyOperationsPreserveContiguousEventOrderingAndValidHashChain() throws Exception {
        AcquisitionOutcome acq = custodyService.acquireEvidence(
                OriginalArtifact.fromRawText(sampleEml("Concurrency", "c@sender.example", "Body"), "concurrent.eml"));
        String evidenceId = acq.record().evidenceId();

        int workerCount = 12;
        ExecutorService pool = Executors.newFixedThreadPool(6);
        try {
            List<Callable<Void>> tasks = new ArrayList<>();
            for (int i = 0; i < workerCount; i++) {
                final int idx = i;
                tasks.add(() -> {
                    custodyService.recordEvidenceAccessed(
                            evidenceId, "CONCURRENT_CHECK_" + idx, Map.of("worker", Integer.toString(idx)));
                    return null;
                });
            }
            List<Future<Void>> futures = pool.invokeAll(tasks);
            for (Future<Void> f : futures) {
                f.get(5, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }

        List<ChainOfCustodyEvent> events = custodyService.getCustodyEvents(evidenceId);
        assertThat(events).hasSize(2 + workerCount);
        AuditChainVerificationResult verify = integrityService.verifyAuditChain(evidenceId);
        assertThat(verify.status()).isEqualTo(AuditChainStatus.AUDIT_CHAIN_VALID);
        assertThat(verify.totalEventsChecked()).isEqualTo(2 + workerCount);
    }

    // =========================================================================
    // C. AUDIT CHAIN VERIFICATION (TAMPER DETECTION)
    // =========================================================================

    @Test
    void auditChainVerificationDetectsModifiedEventContents() throws Exception {
        AnalysisResult res = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("Tamper Content", "t@sender.example", "Body"), "tamper1.eml"),
                true
        );
        Path auditPath = custodyService.resolveAuditLogPath(res.evidenceId());
        List<String> lines = Files.readAllLines(auditPath, StandardCharsets.UTF_8);
        lines.set(2, lines.get(2).replace("airGapped=true", "airGapped=false"));
        Files.write(auditPath, lines, StandardCharsets.UTF_8);

        AuditChainVerificationResult check = integrityService.verifyAuditChain(res.evidenceId());
        assertThat(check.status()).isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);
        assertThat(check.failedSequenceNumber()).isEqualTo(3L);
        assertThat(check.detail()).contains("SHA-256 mismatch");
    }

    @Test
    void auditChainVerificationDetectsDeletedMiddleAndDeletedTailEventsPermanently() throws Exception {
        // 1. Deleted middle event (#3 removed)
        AnalysisResult rMid = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("Delete Mid", "m@sender.example", "Body M"), "del-mid.eml"),
                true
        );
        Path midPath = custodyService.resolveAuditLogPath(rMid.evidenceId());
        List<String> midLines = new ArrayList<>(Files.readAllLines(midPath, StandardCharsets.UTF_8));
        midLines.remove(2); // delete sequence #3
        Files.write(midPath, midLines, StandardCharsets.UTF_8);

        AuditChainVerificationResult midRes = integrityService.verifyAuditChain(rMid.evidenceId());
        assertThat(midRes.status()).isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);
        assertThat(midRes.failedSequenceNumber()).isEqualTo(3L);

        // 2. Deleted tail event (last line truncated) -> detected AND stays INVALID on repeat checks!
        AnalysisResult rTail = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("Delete Tail", "tl@sender.example", "Body T"), "del-tail.eml"),
                true
        );
        Path tailPath = custodyService.resolveAuditLogPath(rTail.evidenceId());
        List<String> tailLines = new ArrayList<>(Files.readAllLines(tailPath, StandardCharsets.UTF_8));
        tailLines.remove(tailLines.size() - 1);
        Files.write(tailPath, tailLines, StandardCharsets.UTF_8);

        AuditChainVerificationResult tailFirst = integrityService.verifyAuditChain(rTail.evidenceId());
        assertThat(tailFirst.status()).isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);
        assertThat(tailFirst.detail()).containsIgnoringCase("truncation");

        AuditChainVerificationResult tailSecond = integrityService.verifyAuditChain(rTail.evidenceId());
        assertThat(tailSecond.status()).isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);
    }

    @Test
    void auditChainVerificationDetectsReorderedEventsBrokenPrevHashBadStoredHashEmptyAndMalformedJson() throws Exception {
        // Reordered events (#2 and #3 swapped)
        AnalysisResult rSwap = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("Swap", "s1@sender.example", "B1"), "swap.eml"), true);
        Path swapPath = custodyService.resolveAuditLogPath(rSwap.evidenceId());
        List<String> swapLines = new ArrayList<>(Files.readAllLines(swapPath, StandardCharsets.UTF_8));
        Collections.swap(swapLines, 1, 2);
        Files.write(swapPath, swapLines, StandardCharsets.UTF_8);
        assertThat(integrityService.verifyAuditChain(rSwap.evidenceId()).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);

        // Broken previousEventHash reference
        AnalysisResult rPrev = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("PrevHash", "s2@sender.example", "B2"), "prev.eml"), true);
        Path prevPath = custodyService.resolveAuditLogPath(rPrev.evidenceId());
        List<String> prevLines = new ArrayList<>(Files.readAllLines(prevPath, StandardCharsets.UTF_8));
        JsonNode node2 = objectMapper.readTree(prevLines.get(1));
        String origPrev = node2.path("previousEventHash").asText();
        prevLines.set(1, prevLines.get(1).replace(origPrev, "f".repeat(64)));
        Files.write(prevPath, prevLines, StandardCharsets.UTF_8);
        AuditChainVerificationResult prevCheck = integrityService.verifyAuditChain(rPrev.evidenceId());
        assertThat(prevCheck.status()).isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);
        assertThat(prevCheck.detail()).contains("previousEventHash");

        // Incorrect stored eventHash
        AnalysisResult rBadHash = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("BadHash", "s3@sender.example", "B3"), "badhash.eml"), true);
        Path bhPath = custodyService.resolveAuditLogPath(rBadHash.evidenceId());
        List<String> bhLines = new ArrayList<>(Files.readAllLines(bhPath, StandardCharsets.UTF_8));
        String realHash1 = objectMapper.readTree(bhLines.get(0)).path("eventHash").asText();
        bhLines.set(0, bhLines.get(0).replace(realHash1, "a".repeat(64)));
        Files.write(bhPath, bhLines, StandardCharsets.UTF_8);
        assertThat(integrityService.verifyAuditChain(rBadHash.evidenceId()).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);

        // Empty chain (0-byte file) -> AUDIT_CHAIN_INVALID; missing file -> AUDIT_CHAIN_UNAVAILABLE
        AnalysisResult rEmpty = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("EmptyChain", "s4@sender.example", "B4"), "emptychain.eml"), true);
        Path emptyPath = custodyService.resolveAuditLogPath(rEmpty.evidenceId());
        Files.write(emptyPath, new byte[0]);
        assertThat(integrityService.verifyAuditChain(rEmpty.evidenceId()).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);

        Files.delete(emptyPath);
        assertThat(integrityService.verifyAuditChain(rEmpty.evidenceId()).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_UNAVAILABLE);

        // Invalid metadata serialization ("metadata": "corrupted-scalar-instead-of-map")
        AnalysisResult rMeta = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("BadMeta", "s5@sender.example", "B5"), "badmeta.eml"), true);
        Path metaPath = custodyService.resolveAuditLogPath(rMeta.evidenceId());
        List<String> metaLines = new ArrayList<>(Files.readAllLines(metaPath, StandardCharsets.UTF_8));
        metaLines.set(1, "{\"eventId\":\"x\",\"metadata\":\"not-an-object\"}");
        Files.write(metaPath, metaLines, StandardCharsets.UTF_8);
        AuditChainVerificationResult metaCheck = integrityService.verifyAuditChain(rMeta.evidenceId());
        assertThat(metaCheck.status()).isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);
        assertThat(metaCheck.failedSequenceNumber()).isEqualTo(2L);
    }

    // =========================================================================
    // D. EVIDENCE INTEGRITY VERIFICATION & ORTHOGONALITY
    // =========================================================================

    @Test
    void evidenceIntegrityDetectsIntactModifiedMissingStorageErrorAndRemainsOrthogonalToAuditChain() throws Exception {
        // 1. Unverified initially -> NOT_VERIFIED for both
        AnalysisResult r1 = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("Intact1", "i1@sender.example", "Payload 1"), "intact1.eml"), true);
        EvidenceVerificationSummary initial = integrityService.getVerificationSummary(r1.evidenceId());
        assertThat(initial.evidenceIntegrityStatus()).isEqualTo(EvidenceIntegrityStatus.NOT_VERIFIED);
        assertThat(initial.auditChainStatus()).isEqualTo(AuditChainStatus.NOT_VERIFIED);

        // 2. Both verified intact -> INTEGRITY_VERIFIED & AUDIT_CHAIN_VALID
        EvidenceIntegrityVerificationResult evOk = integrityService.verifyOriginalEvidence(r1.evidenceId());
        AuditChainVerificationResult audOk = integrityService.verifyAuditChain(r1.evidenceId());
        assertThat(evOk.status()).isEqualTo(EvidenceIntegrityStatus.INTEGRITY_VERIFIED);
        assertThat(audOk.status()).isEqualTo(AuditChainStatus.AUDIT_CHAIN_VALID);
        // Second audit chain verification also passes cleanly (proving verification event has no circular dependency!)
        assertThat(integrityService.verifyAuditChain(r1.evidenceId()).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_VALID);

        // 3. Original bytes modified on disk, audit chain untouched -> INTEGRITY_MISMATCH + AUDIT_CHAIN_VALID
        AnalysisResult r2 = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("ModifiedBytes", "i2@sender.example", "Payload 2"), "mod.eml"), true);
        Files.writeString(custodyService.resolveObjectPath(r2.evidenceId()), "\nTAMPERED_BYTE", StandardOpenOption.APPEND);
        assertThat(integrityService.verifyOriginalEvidence(r2.evidenceId()).status())
                .isEqualTo(EvidenceIntegrityStatus.INTEGRITY_MISMATCH);
        assertThat(integrityService.verifyAuditChain(r2.evidenceId()).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_VALID);

        // 4. Original bytes intact, audit chain tampered -> INTEGRITY_VERIFIED + AUDIT_CHAIN_INVALID
        AnalysisResult r3 = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("AuditTamper", "i3@sender.example", "Payload 3"), "audtamper.eml"), true);
        Path aud3 = custodyService.resolveAuditLogPath(r3.evidenceId());
        List<String> l3 = new ArrayList<>(Files.readAllLines(aud3, StandardCharsets.UTF_8));
        l3.set(0, l3.get(0).replace("Original email evidence", "Forged email evidence"));
        Files.write(aud3, l3, StandardCharsets.UTF_8);
        assertThat(integrityService.verifyOriginalEvidence(r3.evidenceId()).status())
                .isEqualTo(EvidenceIntegrityStatus.INTEGRITY_VERIFIED);
        assertThat(integrityService.verifyAuditChain(r3.evidenceId()).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_INVALID);

        // 5. Original bytes missing from disk -> EVIDENCE_MISSING
        AnalysisResult r4 = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("MissingBytes", "i4@sender.example", "Payload 4"), "missing.eml"), true);
        Files.delete(custodyService.resolveObjectPath(r4.evidenceId()));
        assertThat(integrityService.verifyOriginalEvidence(r4.evidenceId()).status())
                .isEqualTo(EvidenceIntegrityStatus.EVIDENCE_MISSING);

        // 6. Digest calculation / storage error -> VERIFICATION_ERROR
        AnalysisResult r5 = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("ErrorCase", "i5@sender.example", "Payload 5"), "err.eml"), true);
        EvidenceIntegrityService brokenDigestVerifier = new EvidenceIntegrityService(custodyService, "UNSUPPORTED-SHA-999");
        assertThat(brokenDigestVerifier.verifyOriginalEvidence(r5.evidenceId()).status())
                .isEqualTo(EvidenceIntegrityStatus.VERIFICATION_ERROR);
    }

    // =========================================================================
    // E. CASE MANAGEMENT INTEGRATION
    // =========================================================================

    @Test
    void multipleEvidenceItemsCanAssociateWithSingleCasePreservingHistoryAndAuditTrail() {
        AnalysisResult primary = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("Wave 1", "w1@attacker.example", "Lure 1"), "wave1.eml"), true);
        AnalysisResult secondary = parserService.analyze(
                OriginalArtifact.fromRawText(sampleEml("Wave 2", "w2@attacker.example", "Lure 2"), "wave2.eml"), true);

        String mainCaseId = primary.caseId();
        String oldSecondaryCaseId = secondary.caseId();

        EvidenceRecord reassigned = caseService.associateEvidenceWithCase(
                mainCaseId, secondary.evidenceId(), "Consolidated multi-email incident");

        assertThat(reassigned.associatedCaseId()).isEqualTo(mainCaseId);
        assertThat(reassigned.caseAssociationHistory()).hasSize(2);
        assertThat(reassigned.caseAssociationHistory().get(0).caseId()).isEqualTo(oldSecondaryCaseId);
        assertThat(reassigned.caseAssociationHistory().get(0).disassociatedAtUtc()).isNotNull();
        assertThat(reassigned.caseAssociationHistory().get(1).caseId()).isEqualTo(mainCaseId);
        assertThat(reassigned.caseAssociationHistory().get(1).disassociatedAtUtc()).isNull();

        List<EvidenceRecord> mainCaseEvidence = caseService.getCaseEvidence(mainCaseId);
        assertThat(mainCaseEvidence).extracting(EvidenceRecord::evidenceId)
                .containsExactlyInAnyOrder(primary.evidenceId(), secondary.evidenceId());

        // Prior case records a CUSTODY_AUDIT note and retains custody events so evidence never silently disappears
        CaseRecord priorCase = caseService.getCase(oldSecondaryCaseId).orElseThrow();
        assertThat(priorCase.notes()).anyMatch(n -> "CUSTODY_AUDIT".equals(n.author())
                && n.content().contains(secondary.evidenceId())
                && n.content().contains(mainCaseId));
        assertThat(caseService.getCaseCustodyEvents(oldSecondaryCaseId))
                .extracting(ChainOfCustodyEvent::eventType)
                .contains(CustodyEventType.EVIDENCE_DISASSOCIATED_FROM_CASE, CustodyEventType.EVIDENCE_ASSOCIATED_WITH_CASE);

        // Deleting main case archives associated evidence without deleting original artifact or invalidating audit chain
        assertThat(caseService.deleteCase(mainCaseId)).isTrue();
        EvidenceRecord archivedEv = custodyService.requireEvidence(primary.evidenceId());
        assertThat(archivedEv.processingStatus()).isEqualTo(EvidenceProcessingStatus.ARCHIVED);
        assertThat(archivedEv.associatedCaseId()).isNull();
        assertThat(integrityService.verifyOriginalEvidence(primary.evidenceId()).status())
                .isEqualTo(EvidenceIntegrityStatus.INTEGRITY_VERIFIED);
        assertThat(integrityService.verifyAuditChain(primary.evidenceId()).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_VALID);
    }

    // =========================================================================
    // F. REPORT INTEGRATION, DETACHED HASHING & FAILURE HANDLING
    // =========================================================================

    @Test
    void reportsReflectExplicitVerificationStatusesAndUseNonCircularDetachedManifestHashing() {
        AnalysisResult res = parserService.analyze(
                OriginalArtifact.fromUploadedBytes(
                        sampleEml("Report Hash Test", "rep@sender.example", "<p>Invoice</p>")
                                .getBytes(StandardCharsets.UTF_8),
                        "invoice-phish.eml"),
                true
        );

        // Initial report before verification explicitly displays NOT_VERIFIED
        assertThat(res.markdownReport())
                .contains(res.evidenceId())
                .contains(res.caseId())
                .contains("invoice-phish.eml")
                .contains(res.sha256())
                .contains("NOT_VERIFIED");

        // Verify original evidence only (leave audit chain unverified) -> report reflects exact orthogonal states
        integrityService.verifyOriginalEvidence(res.evidenceId());
        EvidenceRecord afterEvVerify = custodyService.requireEvidence(res.evidenceId());
        EvidenceIntegritySummary partialSummary = custodyService.buildIntegritySummary(
                afterEvVerify, res.caseId(), res.evidenceIntegrity().analyzedAtUtc());

        GeneratedReportArtifact exported = exportService.buildExportArtifact(res, partialSummary, "MARKDOWN");
        ChainOfCustodyEvent exportEvent = custodyService.recordReportExported(exported.manifest());

        assertThat(exported.content())
                .contains("INTEGRITY_VERIFIED")
                .contains("NOT_VERIFIED"); // audit chain still NOT_VERIFIED!

        // Non-circular report hashing: manifest SHA-256 matches exact UTF-8 report bytes and is NOT embedded inside report
        String expectedReportSha256 = EmailHeaderUtils.sha256Hex(exported.content().getBytes(StandardCharsets.UTF_8));
        assertThat(exported.manifest().reportSha256()).isEqualTo(expectedReportSha256);
        assertThat(exported.content()).doesNotContain(exported.manifest().reportSha256());

        assertThat(exportEvent.eventType()).isEqualTo(CustodyEventType.REPORT_EXPORTED);
        assertThat(custodyService.listManifestsForEvidence(res.evidenceId()))
                .extracting("manifestId")
                .contains(exported.manifest().manifestId());
    }

    @Test
    void failedAnalysisRecordsAnalysisFailedEventWithoutProducingFalseCompletionEvent() {
        OriginalArtifact headerlessArtifact = OriginalArtifact.fromUploadedBytes(
                "This payload has no RFC 5322 colon headers at all\r\nJust plain lines.".getBytes(StandardCharsets.UTF_8),
                "malformed-no-headers.eml"
        );

        assertThatThrownBy(() -> parserService.analyze(headerlessArtifact, true))
                .isInstanceOf(IllegalArgumentException.class);

        EvidenceRecord failedRecord = custodyService.findBySha256(headerlessArtifact.sha256()).orElseThrow();
        assertThat(failedRecord.processingStatus()).isEqualTo(EvidenceProcessingStatus.ANALYSIS_FAILED);

        List<ChainOfCustodyEvent> events = custodyService.getCustodyEvents(failedRecord.evidenceId());
        assertThat(events).extracting(ChainOfCustodyEvent::eventType).containsExactly(
                CustodyEventType.EVIDENCE_ACQUIRED,
                CustodyEventType.HASH_CALCULATED,
                CustodyEventType.ANALYSIS_STARTED,
                CustodyEventType.ANALYSIS_FAILED
        );
        assertThat(events).extracting(ChainOfCustodyEvent::eventType)
                .doesNotContain(CustodyEventType.ANALYSIS_COMPLETED);
    }

    // =========================================================================
    // G. PERSISTENCE ACROSS RESTARTS & INTERRUPTED STAGING RECOVERY
    // =========================================================================

    @Test
    void evidenceMetadataAuditChainAndOriginalBytesSurviveRestartAndIgnoreInterruptedStagingFiles() throws Exception {
        byte[] rawBytes = sampleEml("Restart Survival", "persist@sender.example", "<p>Persistent</p>")
                .getBytes(StandardCharsets.UTF_8);
        AnalysisResult beforeRestart = parserService.analyze(
                OriginalArtifact.fromUploadedBytes(rawBytes, "persistent-evidence.eml"), true);
        String evidenceId = beforeRestart.evidenceId();
        String caseId = beforeRestart.caseId();

        // Simulate an interrupted in-flight write leaving orphan .part files in evidence/.tmp/
        Path stagingDir = evidenceDir.resolve(".tmp");
        Files.createDirectories(stagingDir);
        Path orphanPart = stagingDir.resolve(UUID.randomUUID() + ".record.part.99999");
        Files.writeString(orphanPart, "{\"partial\":", StandardCharsets.UTF_8);

        // Simulate full application restart by instantiating fresh service instances over the same directories
        EvidenceCustodyService restartedCustody = new EvidenceCustodyService(
                evidenceDir.toString(), reportsDir.toString(), objectMapper);
        EvidenceIntegrityService restartedIntegrity = new EvidenceIntegrityService(restartedCustody);
        CaseManagementService restartedCases = new CaseManagementService(
                casesDir.toString(), reportsDir.toString(), evidenceDir.toString(), objectMapper, restartedCustody);

        // Orphan staging file cleaned on startup and never surfaces as an EvidenceRecord
        assertThat(Files.exists(orphanPart)).isFalse();
        assertThat(restartedCustody.listEvidence()).hasSize(1);

        EvidenceRecord reloadedRecord = restartedCustody.requireEvidence(evidenceId);
        assertThat(reloadedRecord.originalSha256()).isEqualTo(beforeRestart.sha256());
        assertThat(reloadedRecord.associatedCaseId()).isEqualTo(caseId);

        assertThat(restartedCases.getCase(caseId)).isPresent();
        assertThat(restartedCustody.getVerifiedOriginalBytes(evidenceId, false)).contains(rawBytes);

        assertThat(restartedIntegrity.verifyOriginalEvidence(evidenceId).status())
                .isEqualTo(EvidenceIntegrityStatus.INTEGRITY_VERIFIED);
        assertThat(restartedIntegrity.verifyAuditChain(evidenceId).status())
                .isEqualTo(AuditChainStatus.AUDIT_CHAIN_VALID);
    }
}
