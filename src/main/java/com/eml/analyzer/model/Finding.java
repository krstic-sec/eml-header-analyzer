package com.eml.analyzer.model;

import java.util.List;
import java.util.Map;

/**
 * Standardized forensic finding structure shared across analyzers, correlation engine,
 * risk scoring, UI presentation, exports (JSON/Markdown/STIX), and analyst triage.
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
        List<Integer> matchedLines
) {}
