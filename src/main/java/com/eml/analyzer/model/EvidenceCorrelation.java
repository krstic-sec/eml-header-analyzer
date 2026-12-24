package com.eml.analyzer.model;

import java.util.List;

/**
 * Analytical relationship grouping multiple independent findings that corroborate
 * a broader phishing or abuse pattern without introducing new scoring categories.
 */
public record EvidenceCorrelation(
        String correlationId,
        String correlationGroup,
        String patternName,
        String severity,
        int independentSignalCount,
        List<String> findingIds,
        List<String> categoriesInvolved,
        List<String> sharedIocs,
        List<String> supportingEvidence,
        String analystExplanation,
        String confidenceNote
) {
    public EvidenceCorrelation {
        findingIds = findingIds != null ? List.copyOf(findingIds) : List.of();
        categoriesInvolved = categoriesInvolved != null ? List.copyOf(categoriesInvolved) : List.of();
        sharedIocs = sharedIocs != null ? List.copyOf(sharedIocs) : List.of();
        supportingEvidence = supportingEvidence != null ? List.copyOf(supportingEvidence) : List.of();
    }

    public EvidenceCorrelation(
            String correlationId,
            String patternName,
            String severity,
            int independentSignalCount,
            List<String> findingIds,
            List<String> categoriesInvolved,
            String analystExplanation,
            String confidenceNote
    ) {
        this(
                correlationId,
                null,
                patternName,
                severity,
                independentSignalCount,
                findingIds,
                categoriesInvolved,
                List.of(),
                List.of(),
                analystExplanation,
                confidenceNote
        );
    }
}
