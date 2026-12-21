package com.eml.analyzer.model;

/**
 * Detached cryptographic integrity manifest for an exported forensic report.
 *
 * <p>{@code reportSha256} is computed over the exact UTF-8 bytes of the exported report document
 * and stored in this separate manifest to avoid circular self-hashing inside the report payload.
 */
public record ReportIntegrityManifest(
        String manifestId,
        String reportFormat,
        String reportFilename,
        String reportSha256,
        long reportSizeBytes,
        String generatedAtUtc,
        String applicationVersion,
        String evidenceId,
        String caseId,
        String originalEvidenceSha256,
        EvidenceIntegrityStatus evidenceIntegrityStatus,
        AuditChainStatus auditChainStatus,
        boolean piiRedacted
) {}
