package com.eml.analyzer.benchmark;

import java.util.List;

/**
 * Measured analytical outcome for one benchmark scenario.
 */
public record BenchmarkCaseOutcome(
        String scenarioId,
        String scenarioGroup,
        String description,
        boolean expectedPositive,
        boolean predictedPositive,
        String classificationOutcome,
        int riskScore,
        String riskLevel,
        int confidenceScore,
        String confidenceLevel,
        int coverageScore,
        String coverageLevel,
        String automatedVerdict,
        List<String> activeFindingIds,
        List<String> suppressedFindingIds,
        List<String> correlationGroups
) {
    public BenchmarkCaseOutcome {
        activeFindingIds = activeFindingIds != null ? List.copyOf(activeFindingIds) : List.of();
        suppressedFindingIds = suppressedFindingIds != null ? List.copyOf(suppressedFindingIds) : List.of();
        correlationGroups = correlationGroups != null ? List.copyOf(correlationGroups) : List.of();
    }
}
