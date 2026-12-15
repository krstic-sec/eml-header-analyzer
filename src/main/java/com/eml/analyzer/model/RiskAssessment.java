package com.eml.analyzer.model;

import java.util.List;
import java.util.Map;

/**
 * Separates three distinct concepts:
 * 1. riskScore (0-100): How suspicious observed indicators are.
 * 2. confidence (LOW/MEDIUM/HIGH + score): How complete and reliable available evidence is.
 * 3. automatedVerdict: Machine triage suggestion (distinct from human analyst verdict).
 */
public record RiskAssessment(
        int riskScore,
        String riskLevel,
        String confidence,
        int confidenceScore,
        String confidenceRationale,
        String automatedVerdict,
        String executiveSummary,
        Map<String, Integer> categoryScores,
        List<ScoreContribution> scoreBreakdown
) {
    public record ScoreContribution(
            String findingId,
            String category,
            String title,
            int rawWeight,
            int appliedWeight,
            String adjustmentNote
    ) {}
}
