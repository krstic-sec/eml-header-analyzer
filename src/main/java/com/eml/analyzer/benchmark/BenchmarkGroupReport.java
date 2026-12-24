package com.eml.analyzer.benchmark;

import java.util.List;

/**
 * Per-scenario-group confusion matrix and individual fixture outcomes.
 */
public record BenchmarkGroupReport(
        String groupName,
        ConfusionMatrix confusionMatrix,
        List<BenchmarkCaseOutcome> outcomes
) {
    public BenchmarkGroupReport {
        outcomes = outcomes != null ? List.copyOf(outcomes) : List.of();
    }
}
