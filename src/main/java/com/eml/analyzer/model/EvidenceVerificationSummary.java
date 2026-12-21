package com.eml.analyzer.model;

/**
 * Read-only summary of the latest independent verification states for an evidence item.
 * Never reports verified success unless explicit verification was actually executed.
 */
public record EvidenceVerificationSummary(
        String evidenceId,
        String associatedCaseId,
        String originalSha256,
        EvidenceIntegrityStatus evidenceIntegrityStatus,
        String lastIntegrityVerifiedAtUtc,
        AuditChainStatus auditChainStatus,
        String lastAuditVerifiedAtUtc,
        long custodyEventCount,
        String latestCustodyEventHash
) {}
