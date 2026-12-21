package com.eml.analyzer.model;

import java.util.List;

/**
 * Persistent acquisition and custody metadata record for an email evidence item.
 *
 * <p>Forensic invariants:
 * <ul>
 *   <li>{@code evidenceId} is a stable RFC 4122 UUID independent of {@code originalFilename}.</li>
 *   <li>{@code originalSha256}, {@code originalSizeBytes}, {@code acquiredAtUtc}, {@code acquisitionMethod},
 *       and {@code byteRepresentation} are sealed at initial acquisition and never overwritten.</li>
 *   <li>{@code operatorId} is populated only when authenticated user identities exist ({@code null} in local
 *       single-user desktop mode and shared-token remote mode; never fabricated).</li>
 *   <li>Internal host filesystem paths are never stored in this record or exposed over REST endpoints.</li>
 * </ul>
 */
public record EvidenceRecord(
        String evidenceId,
        String associatedCaseId,
        List<CaseAssociationEntry> caseAssociationHistory,
        String originalFilename,
        long originalSizeBytes,
        String originalSha256,
        String byteRepresentation,
        String acquiredAtUtc,
        AcquisitionMethod acquisitionMethod,
        String originalContentType,
        EvidenceProcessingStatus processingStatus,
        String applicationVersion,
        String operatorId,
        EvidenceIntegrityStatus lastIntegrityStatus,
        String lastIntegrityVerifiedAtUtc,
        AuditChainStatus lastAuditChainStatus,
        String lastAuditVerifiedAtUtc,
        long custodyEventCount,
        String latestCustodyEventHash
) {
    public EvidenceRecord {
        caseAssociationHistory = caseAssociationHistory != null ? List.copyOf(caseAssociationHistory) : List.of();
        lastIntegrityStatus = lastIntegrityStatus != null ? lastIntegrityStatus : EvidenceIntegrityStatus.NOT_VERIFIED;
        lastAuditChainStatus = lastAuditChainStatus != null ? lastAuditChainStatus : AuditChainStatus.NOT_VERIFIED;
    }

    /**
     * Historical association record tracking every forensic case an evidence item has been linked to.
     */
    public record CaseAssociationEntry(
            String caseId,
            String associatedAtUtc,
            String disassociatedAtUtc,
            String note
    ) {}
}
