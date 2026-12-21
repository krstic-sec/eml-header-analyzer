package com.eml.analyzer.model;

import java.util.List;
import java.util.Map;

/**
 * Persistent local forensic case record.
 * Stores artifact hash, associated Evidence IDs, metadata, findings, IOCs, and human analyst workflow state
 * without persisting unnecessary copies of raw email bodies.
 */
public record CaseRecord(
        String caseId,
        String createdAt,
        String updatedAt,
        String sourceFilename,
        String artifactSha256,
        String subject,
        String fromAddress,
        int riskScore,
        String riskLevel,
        String automatedVerdict,
        String investigationStatus,
        String analystVerdict,
        String analystReasoning,
        List<AnalystNote> notes,
        Map<String, String> findingReviews,
        List<Finding> findings,
        List<String> iocSummary,
        List<String> evidenceIds
) {
    public CaseRecord {
        notes = notes != null ? List.copyOf(notes) : List.of();
        findingReviews = findingReviews != null ? Map.copyOf(findingReviews) : Map.of();
        findings = findings != null ? List.copyOf(findings) : List.of();
        iocSummary = iocSummary != null ? List.copyOf(iocSummary) : List.of();
        evidenceIds = evidenceIds != null ? List.copyOf(evidenceIds) : List.of();
    }

    public CaseRecord(
            String caseId,
            String createdAt,
            String updatedAt,
            String sourceFilename,
            String artifactSha256,
            String subject,
            String fromAddress,
            int riskScore,
            String riskLevel,
            String automatedVerdict,
            String investigationStatus,
            String analystVerdict,
            String analystReasoning,
            List<AnalystNote> notes,
            Map<String, String> findingReviews,
            List<Finding> findings,
            List<String> iocSummary
    ) {
        this(
                caseId, createdAt, updatedAt, sourceFilename, artifactSha256,
                subject, fromAddress, riskScore, riskLevel, automatedVerdict,
                investigationStatus, analystVerdict, analystReasoning,
                notes, findingReviews, findings, iocSummary, List.of()
        );
    }

    public record AnalystNote(
            String id,
            String createdAt,
            String author,
            String content
    ) {}
}
