package com.eml.analyzer.model;

import java.util.List;
import java.util.Map;

/**
 * Explicitly separates four distinct analytical dimensions:
 * 1. riskScore (0-100): How dangerous the observed positive threat indicators are (missing checks add 0 risk).
 * 2. confidence (LOW/MEDIUM/HIGH + 0-100%): How strongly the available evidence supports the assessment.
 * 3. coverage (STATIC_ONLY/PARTIAL/HIGH/FULL + 0-100%): How much of the intended analysis pipeline completed.
 * 4. automatedVerdict: Machine triage suggestion (distinguishing BENIGN_LOW_RISK from UNVERIFIED_LOW_RISK).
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
        List<ScoreContribution> scoreBreakdown,
        String coverage,
        int coverageScore,
        int completedChecks,
        int totalIntendedChecks,
        String coverageRationale
) {
    public RiskAssessment(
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
        this(
                riskScore,
                riskLevel,
                confidence,
                confidenceScore,
                confidenceRationale,
                automatedVerdict,
                executiveSummary,
                categoryScores,
                scoreBreakdown,
                "PARTIAL",
                0,
                0,
                0,
                ""
        );
    }

    public record ScoreContribution(
            String findingId,
            String category,
            String title,
            int rawWeight,
            int appliedWeight,
            String adjustmentNote
    ) {}
}
