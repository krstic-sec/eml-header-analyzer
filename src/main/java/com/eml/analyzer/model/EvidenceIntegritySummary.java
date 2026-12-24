package com.eml.analyzer.model;

/**
 * Evidence acquisition and verification snapshot embedded inside {@link AnalysisResult} and forensic reports.
 * Distinguishes immutable original evidence metadata from derived analysis findings and explicit verification results.
 */
public record EvidenceIntegritySummary(
        String evidenceId,
        String caseId,
        String originalFilename,
        long originalSizeBytes,
        String originalSha256,
        AcquisitionMethod acquisitionMethod,
        String byteRepresentation,
        String originalContentType,
        String acquiredAtUtc,
        String analyzedAtUtc,
        EvidenceIntegrityStatus evidenceIntegrityStatus,
        String lastIntegrityVerifiedAtUtc,
        AuditChainStatus auditChainStatus,
        String lastAuditVerifiedAtUtc,
        String applicationVersion,
        long custodyEventCount,
        String latestCustodyEventHash
) {
    public EvidenceIntegritySummary {
        evidenceIntegrityStatus = evidenceIntegrityStatus != null
                ? evidenceIntegrityStatus
                : EvidenceIntegrityStatus.NOT_VERIFIED;
        auditChainStatus = auditChainStatus != null
                ? auditChainStatus
                : AuditChainStatus.NOT_VERIFIED;
    }

    public EvidenceIntegritySummary(
            String evidenceId,
            String caseId,
            String originalFilename,
            long originalSizeBytes,
            String originalSha256,
            AcquisitionMethod acquisitionMethod,
            String byteRepresentation,
            String originalContentType,
            String acquiredAtUtc,
            String analyzedAtUtc,
            EvidenceIntegrityStatus evidenceIntegrityStatus,
            String lastIntegrityVerifiedAtUtc,
            AuditChainStatus auditChainStatus,
            String lastAuditVerifiedAtUtc,
            String applicationVersion
    ) {
        this(
                evidenceId, caseId, originalFilename, originalSizeBytes, originalSha256,
                acquisitionMethod, byteRepresentation, originalContentType, acquiredAtUtc, analyzedAtUtc,
                evidenceIntegrityStatus, lastIntegrityVerifiedAtUtc, auditChainStatus, lastAuditVerifiedAtUtc,
                applicationVersion, 0L, null
        );
    }
}
