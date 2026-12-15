package com.eml.analyzer.model;

import java.util.List;

public record EvidenceCorrelation(
        String correlationId,
        String patternName,
        String severity,
        int independentSignalCount,
        List<String> findingIds,
        List<String> categoriesInvolved,
        String analystExplanation,
        String confidenceNote
) {}
