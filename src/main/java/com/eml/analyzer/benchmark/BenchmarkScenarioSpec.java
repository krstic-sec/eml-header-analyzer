package com.eml.analyzer.benchmark;

import com.eml.analyzer.model.OriginalArtifact;

import java.util.Objects;

/**
 * Specification of a single deterministic synthetic email scenario in the detection benchmark corpus.
 */
public record BenchmarkScenarioSpec(
        String scenarioId,
        String scenarioGroup,
        String description,
        boolean expectedPositive,
        OriginalArtifact artifact,
        boolean airGapped
) {
    public BenchmarkScenarioSpec {
        Objects.requireNonNull(scenarioId, "scenarioId");
        Objects.requireNonNull(scenarioGroup, "scenarioGroup");
        Objects.requireNonNull(description, "description");
        Objects.requireNonNull(artifact, "artifact");
    }
}
