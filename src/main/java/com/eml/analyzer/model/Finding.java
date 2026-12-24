package com.eml.analyzer.model;

import java.util.List;
import java.util.Map;

/**
 * Standardized forensic finding structure shared across analyzers, correlation engine,
 * risk scoring, UI presentation, exports (JSON/Markdown/STIX), and analyst triage.
 *
 * <p>Phase 4 preserves duplicate findings and their original evidence non-destructively while
 * marking secondary occurrences {@code duplicateSuppressed = true} so identical underlying
 * indicators never inflate Risk or Confidence.
 */
public record Finding(
        String id,
        String category,
        String severity,
        String title,
        String description,
        Map<String, String> evidence,
        String confidence,
        String source,
        String timestamp,
        String recommendation,
        List<String> relatedIndicators,
        List<MitreTechnique> mitreTechniques,
        int baseWeight,
        List<Integer> matchedLines,
        boolean duplicateSuppressed,
        String duplicateOfFindingId,
        String deduplicationReason,
        List<String> relatedFindingIds,
        List<String> correlationIds
) {
    public Finding {
        evidence = evidence != null ? Map.copyOf(evidence) : Map.of();
        relatedIndicators = relatedIndicators != null ? List.copyOf(relatedIndicators) : List.of();
        mitreTechniques = mitreTechniques != null ? List.copyOf(mitreTechniques) : List.of();
        matchedLines = matchedLines != null ? List.copyOf(matchedLines) : List.of();
        relatedFindingIds = relatedFindingIds != null ? List.copyOf(relatedFindingIds) : List.of();
        correlationIds = correlationIds != null ? List.copyOf(correlationIds) : List.of();
    }

    public Finding(
            String id,
            String category,
            String severity,
            String title,
            String description,
            Map<String, String> evidence,
            String confidence,
            String source,
            String timestamp,
            String recommendation,
            List<String> relatedIndicators,
            List<MitreTechnique> mitreTechniques,
            int baseWeight,
            List<Integer> matchedLines
    ) {
        this(
                id, category, severity, title, description, evidence,
                confidence, source, timestamp, recommendation,
                relatedIndicators, mitreTechniques, baseWeight, matchedLines,
                false, null, null, List.of(), List.of()
        );
    }

    public Finding asDuplicateSuppressed(String primaryFindingId, String reason) {
        return new Finding(
                id, category, severity, title, description, evidence,
                confidence, source, timestamp, recommendation,
                relatedIndicators, mitreTechniques, baseWeight, matchedLines,
                true, primaryFindingId, reason, relatedFindingIds, correlationIds
        );
    }

    public Finding withCorrelations(List<String> relatedIds, List<String> corrIds) {
        return new Finding(
                id, category, severity, title, description, evidence,
                confidence, source, timestamp, recommendation,
                relatedIndicators, mitreTechniques, baseWeight, matchedLines,
                duplicateSuppressed, duplicateOfFindingId, deduplicationReason,
                relatedIds, corrIds
        );
    }
}
