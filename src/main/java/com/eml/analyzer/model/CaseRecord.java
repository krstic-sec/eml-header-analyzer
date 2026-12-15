package com.eml.analyzer.model;

import java.util.List;
import java.util.Map;

/**
 * Persistent local forensic case record.
 * Stores artifact hash, metadata, findings, IOCs, and human analyst workflow state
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
        List<String> iocSummary
) {
    public record AnalystNote(
            String id,
            String createdAt,
            String author,
            String content
    ) {}
}
