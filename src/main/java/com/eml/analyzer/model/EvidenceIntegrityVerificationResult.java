package com.eml.analyzer.model;

/**
 * Structured result of verifying preserved original evidence bytes on disk against the recorded
 * acquisition SHA-256 digest. Kept strictly separate from audit-chain verification.
 */
public record EvidenceIntegrityVerificationResult(
        String evidenceId,
        String associatedCaseId,
        EvidenceIntegrityStatus status,
        String expectedSha256,
        String calculatedSha256,
        long expectedSizeBytes,
        Long actualSizeBytes,
        String verifiedAtUtc,
        String detail,
        String recordedAuditEventId
) {}
