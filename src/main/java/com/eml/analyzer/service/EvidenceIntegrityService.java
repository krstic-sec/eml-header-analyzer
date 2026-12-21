package com.eml.analyzer.service;

import com.eml.analyzer.model.AuditChainStatus;
import com.eml.analyzer.model.AuditChainVerificationResult;
import com.eml.analyzer.model.CustodyEventType;
import com.eml.analyzer.model.EvidenceIntegrityStatus;
import com.eml.analyzer.model.EvidenceIntegrityVerificationResult;
import com.eml.analyzer.model.EvidenceRecord;
import com.eml.analyzer.model.EvidenceVerificationSummary;
import com.eml.analyzer.security.FilenameSanitizer;
import com.eml.analyzer.service.EvidenceCustodyService.AppendOutcome;
import com.eml.analyzer.service.EvidenceCustodyService.AuditLogReadResult;
import com.eml.analyzer.util.CustodyHashChain;
import com.eml.analyzer.util.CustodyHashChain.ChainEvaluation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Dedicated forensic verification service that independently validates:
 * <ol>
 *   <li><b>Original Evidence Byte Integrity</b> ({@link #verifyOriginalEvidence(String)}): streams the
 *       preserved original bytes on disk, recalculates SHA-256, compares against the sealed acquisition
 *       SHA-256, and records {@code INTEGRITY_VERIFIED} or {@code INTEGRITY_VERIFICATION_FAILED}.</li>
 *   <li><b>Chain of Custody Audit-Chain Integrity</b> ({@link #verifyAuditChain(String)}): validates the
 *       entire chronological event sequence from {@link CustodyHashChain#GENESIS_HASH} through the head
 *       event without circular hash dependencies, recording {@code AUDIT_CHAIN_VERIFIED} or
 *       {@code AUDIT_CHAIN_VERIFICATION_FAILED}.</li>
 * </ol>
 *
 * <p>Evidence integrity and audit-chain integrity are strictly orthogonal and never collapsed into a single status.
 */
@Service
public class EvidenceIntegrityService {

    private static final Logger log = LoggerFactory.getLogger(EvidenceIntegrityService.class);

    private final EvidenceCustodyService custodyService;
    private final String digestAlgorithm;

    @Autowired
    public EvidenceIntegrityService(EvidenceCustodyService custodyService) {
        this(custodyService, "SHA-256");
    }

    /**
     * Package-visible constructor supporting deterministic failure-injection testing of digest algorithm errors.
     */
    EvidenceIntegrityService(EvidenceCustodyService custodyService, String digestAlgorithm) {
        this.custodyService = Objects.requireNonNull(custodyService, "custodyService");
        this.digestAlgorithm = Objects.requireNonNull(digestAlgorithm, "digestAlgorithm");
    }

    /**
     * Returns the latest recorded verification states without running a new verification.
     * Reports {@code NOT_VERIFIED} whenever verification has not actually executed.
     */
    public EvidenceVerificationSummary getVerificationSummary(String evidenceId) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        EvidenceRecord rec = custodyService.requireEvidence(safeId);
        return new EvidenceVerificationSummary(
                rec.evidenceId(),
                rec.associatedCaseId(),
                rec.originalSha256(),
                rec.lastIntegrityStatus() != null ? rec.lastIntegrityStatus() : EvidenceIntegrityStatus.NOT_VERIFIED,
                rec.lastIntegrityVerifiedAtUtc(),
                rec.lastAuditChainStatus() != null ? rec.lastAuditChainStatus() : AuditChainStatus.NOT_VERIFIED,
                rec.lastAuditVerifiedAtUtc(),
                rec.custodyEventCount(),
                rec.latestCustodyEventHash()
        );
    }

    /**
     * Recalculates SHA-256 over the preserved original evidence file and compares it against the
     * sealed acquisition hash, recording the verification attempt in the Chain of Custody.
     */
    public EvidenceIntegrityVerificationResult verifyOriginalEvidence(String evidenceId) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return custodyService.withEvidenceLock(safeId, () -> {
            EvidenceRecord rec = custodyService.requireEvidence(safeId);
            String verifiedAtUtc = CustodyHashChain.nowUtc();

            if (!custodyService.isObjectsStorageAccessible()) {
                return recordEvidenceFailureLocked(
                        rec,
                        EvidenceIntegrityStatus.VERIFICATION_ERROR,
                        null,
                        null,
                        verifiedAtUtc,
                        "Original evidence storage repository is currently unavailable or unreadable."
                );
            }

            Path objectPath = custodyService.resolveObjectPath(safeId);
            if (!Files.exists(objectPath)) {
                return recordEvidenceFailureLocked(
                        rec,
                        EvidenceIntegrityStatus.EVIDENCE_MISSING,
                        null,
                        null,
                        verifiedAtUtc,
                        "Preserved original evidence file is missing from local custody storage."
                );
            }
            if (!Files.isRegularFile(objectPath) || !Files.isReadable(objectPath)) {
                return recordEvidenceFailureLocked(
                        rec,
                        EvidenceIntegrityStatus.VERIFICATION_ERROR,
                        null,
                        null,
                        verifiedAtUtc,
                        "Preserved original evidence entry is not a readable regular file."
                );
            }

            MessageDigest digest;
            try {
                digest = MessageDigest.getInstance(digestAlgorithm);
            } catch (NoSuchAlgorithmException e) {
                log.error("Cryptographic digest algorithm '{}' unavailable during integrity check", digestAlgorithm, e);
                return recordEvidenceFailureLocked(
                        rec,
                        EvidenceIntegrityStatus.VERIFICATION_ERROR,
                        null,
                        null,
                        verifiedAtUtc,
                        "SHA-256 calculation failed: cryptographic digest provider unavailable."
                );
            }

            long actualBytes = 0L;
            byte[] buffer = new byte[8192];
            try (InputStream in = Files.newInputStream(objectPath)) {
                int n;
                while ((n = in.read(buffer)) != -1) {
                    digest.update(buffer, 0, n);
                    actualBytes += n;
                }
            } catch (IOException e) {
                log.warn("I/O error verifying preserved evidence {}: {}", safeId, e.toString());
                return recordEvidenceFailureLocked(
                        rec,
                        EvidenceIntegrityStatus.VERIFICATION_ERROR,
                        null,
                        null,
                        verifiedAtUtc,
                        "I/O failure while reading preserved original evidence bytes."
                );
            }

            String calculatedSha256 = HexFormat.of().formatHex(digest.digest());
            String expectedLower = rec.originalSha256().toLowerCase(Locale.ROOT);
            boolean shaMatches = MessageDigest.isEqual(
                    expectedLower.getBytes(StandardCharsets.US_ASCII),
                    calculatedSha256.getBytes(StandardCharsets.US_ASCII)
            );
            boolean sizeMatches = (actualBytes == rec.originalSizeBytes());

            if (shaMatches && sizeMatches) {
                Map<String, String> meta = new LinkedHashMap<>();
                meta.put("actualSizeBytes", Long.toString(actualBytes));
                meta.put("calculatedSha256", calculatedSha256);
                meta.put("expectedSha256", expectedLower);
                meta.put("status", EvidenceIntegrityStatus.INTEGRITY_VERIFIED.name());

                String detail = "Original evidence SHA-256 (" + calculatedSha256 + ") and byte size ("
                        + actualBytes + " B) match acquisition record.";
                AppendOutcome appended = safelyRecordIntegrityOutcome(
                        rec,
                        EvidenceIntegrityStatus.INTEGRITY_VERIFIED,
                        verifiedAtUtc,
                        CustodyEventType.INTEGRITY_VERIFIED,
                        detail,
                        meta
                );
                return new EvidenceIntegrityVerificationResult(
                        safeId,
                        rec.associatedCaseId(),
                        EvidenceIntegrityStatus.INTEGRITY_VERIFIED,
                        expectedLower,
                        calculatedSha256,
                        rec.originalSizeBytes(),
                        actualBytes,
                        verifiedAtUtc,
                        detail,
                        appended != null ? appended.event().eventId() : null
                );
            }

            String mismatchDetail = "Original evidence SHA-256 mismatch detected: expected " + expectedLower
                    + " (" + rec.originalSizeBytes() + " B) but calculated " + calculatedSha256
                    + " (" + actualBytes + " B).";
            return recordEvidenceFailureLocked(
                    rec,
                    EvidenceIntegrityStatus.INTEGRITY_MISMATCH,
                    calculatedSha256,
                    actualBytes,
                    verifiedAtUtc,
                    mismatchDetail
            );
        });
    }

    /**
     * Verifies the complete Chain of Custody hash chain from genesis event {@code #1} through the
     * current head event without circular self-hashing, recording the verification attempt.
     */
    public AuditChainVerificationResult verifyAuditChain(String evidenceId) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return custodyService.withEvidenceLock(safeId, () -> {
            EvidenceRecord rec = custodyService.requireEvidence(safeId);
            String verifiedAtUtc = CustodyHashChain.nowUtc();

            AuditLogReadResult logRead = custodyService.readAuditLogInternal(safeId);
            if (!logRead.fileExists() || logRead.ioError()) {
                String detail = logRead.ioErrorDetail() != null
                        ? logRead.ioErrorDetail()
                        : "Audit chain log file is missing or unavailable for evidence " + safeId + ".";
                custodyService.updateAuditUnavailableStatusLocked(rec, verifiedAtUtc);
                return new AuditChainVerificationResult(
                        safeId,
                        AuditChainStatus.AUDIT_CHAIN_UNAVAILABLE,
                        0,
                        CustodyHashChain.GENESIS_HASH,
                        null,
                        null,
                        null,
                        verifiedAtUtc,
                        detail,
                        null
                );
            }

            if (logRead.corruptedLineNumber() != null) {
                String detail = logRead.corruptionDetail();
                Map<String, String> meta = new LinkedHashMap<>();
                meta.put("corruptedLine", Long.toString(logRead.corruptedLineNumber()));
                meta.put("reason", detail);
                meta.put("status", AuditChainStatus.AUDIT_CHAIN_INVALID.name());

                AppendOutcome appended = safelyRecordAuditOutcome(
                        rec,
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        verifiedAtUtc,
                        CustodyEventType.AUDIT_CHAIN_VERIFICATION_FAILED,
                        "Audit chain verification failed: " + detail,
                        meta,
                        true
                );
                String prevHead = logRead.parsedEvents().isEmpty()
                        ? null
                        : logRead.parsedEvents().get(logRead.parsedEvents().size() - 1).eventHash();
                return new AuditChainVerificationResult(
                        safeId,
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        logRead.parsedEvents().size(),
                        CustodyHashChain.GENESIS_HASH,
                        prevHead,
                        logRead.corruptedLineNumber(),
                        null,
                        verifiedAtUtc,
                        detail,
                        appended != null ? appended.event().eventId() : null
                );
            }

            ChainEvaluation eval = CustodyHashChain.verifyChain(
                    safeId,
                    logRead.parsedEvents(),
                    rec.custodyEventCount(),
                    rec.latestCustodyEventHash()
            );

            if (eval.status() == AuditChainStatus.AUDIT_CHAIN_VALID) {
                Map<String, String> meta = new LinkedHashMap<>();
                meta.put("status", AuditChainStatus.AUDIT_CHAIN_VALID.name());
                meta.put("verifiedEventCount", Integer.toString(eval.checkedCount()));
                if (eval.headEventHash() != null) {
                    meta.put("verifiedHeadHash", eval.headEventHash());
                }

                AppendOutcome appended = safelyRecordAuditOutcome(
                        rec,
                        AuditChainStatus.AUDIT_CHAIN_VALID,
                        verifiedAtUtc,
                        CustodyEventType.AUDIT_CHAIN_VERIFIED,
                        "Verified Chain of Custody SHA-256 hash chain across " + eval.checkedCount() + " events.",
                        meta,
                        false
                );
                return new AuditChainVerificationResult(
                        safeId,
                        AuditChainStatus.AUDIT_CHAIN_VALID,
                        eval.checkedCount(),
                        CustodyHashChain.GENESIS_HASH,
                        eval.headEventHash(),
                        null,
                        null,
                        verifiedAtUtc,
                        eval.detail(),
                        appended != null ? appended.event().eventId() : null
                );
            }

            Map<String, String> failMeta = new LinkedHashMap<>();
            if (eval.failedEventId() != null) failMeta.put("failedEventId", eval.failedEventId());
            if (eval.failedSequenceNumber() != null) failMeta.put("failedSequenceNumber", Long.toString(eval.failedSequenceNumber()));
            failMeta.put("reason", eval.detail());
            failMeta.put("status", AuditChainStatus.AUDIT_CHAIN_INVALID.name());

            AppendOutcome appended = safelyRecordAuditOutcome(
                    rec,
                    AuditChainStatus.AUDIT_CHAIN_INVALID,
                    verifiedAtUtc,
                    CustodyEventType.AUDIT_CHAIN_VERIFICATION_FAILED,
                    "Audit chain verification failed: " + eval.detail(),
                    failMeta,
                    true
            );
            return new AuditChainVerificationResult(
                    safeId,
                    AuditChainStatus.AUDIT_CHAIN_INVALID,
                    eval.checkedCount(),
                    CustodyHashChain.GENESIS_HASH,
                    eval.headEventHash(),
                    eval.failedSequenceNumber(),
                    eval.failedEventId(),
                    verifiedAtUtc,
                    eval.detail(),
                    appended != null ? appended.event().eventId() : null
            );
        });
    }

    private EvidenceIntegrityVerificationResult recordEvidenceFailureLocked(
            EvidenceRecord rec,
            EvidenceIntegrityStatus failureStatus,
            String calculatedSha256,
            Long actualBytes,
            String verifiedAtUtc,
            String detail
    ) {
        Map<String, String> meta = new LinkedHashMap<>();
        if (actualBytes != null) meta.put("actualSizeBytes", Long.toString(actualBytes));
        if (calculatedSha256 != null) meta.put("calculatedSha256", calculatedSha256);
        meta.put("expectedSha256", rec.originalSha256().toLowerCase(Locale.ROOT));
        meta.put("reason", detail);
        meta.put("status", failureStatus.name());

        AppendOutcome appended = safelyRecordIntegrityOutcome(
                rec,
                failureStatus,
                verifiedAtUtc,
                CustodyEventType.INTEGRITY_VERIFICATION_FAILED,
                detail,
                meta
        );
        return new EvidenceIntegrityVerificationResult(
                rec.evidenceId(),
                rec.associatedCaseId(),
                failureStatus,
                rec.originalSha256().toLowerCase(Locale.ROOT),
                calculatedSha256,
                rec.originalSizeBytes(),
                actualBytes,
                verifiedAtUtc,
                detail,
                appended != null ? appended.event().eventId() : null
        );
    }

    private AppendOutcome safelyRecordIntegrityOutcome(
            EvidenceRecord rec,
            EvidenceIntegrityStatus status,
            String verifiedAtUtc,
            CustodyEventType eventType,
            String detail,
            Map<String, String> meta
    ) {
        try {
            return custodyService.recordIntegrityVerificationOutcomeLocked(
                    rec, status, verifiedAtUtc, eventType, detail, meta
            );
        } catch (RuntimeException ex) {
            log.warn("Unable to append integrity verification audit event for {}: {}", rec.evidenceId(), ex.toString());
            return null;
        }
    }

    private AppendOutcome safelyRecordAuditOutcome(
            EvidenceRecord rec,
            AuditChainStatus status,
            String verifiedAtUtc,
            CustodyEventType eventType,
            String detail,
            Map<String, String> meta,
            boolean preserveAnomalyGap
    ) {
        try {
            return custodyService.recordAuditVerificationOutcomeLocked(
                    rec, status, verifiedAtUtc, eventType, detail, meta, preserveAnomalyGap
            );
        } catch (RuntimeException ex) {
            log.warn("Unable to append audit-chain verification event for {}: {}", rec.evidenceId(), ex.toString());
            return null;
        }
    }
}
