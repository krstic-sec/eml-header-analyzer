package com.eml.analyzer.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Explicitly separates four distinct analytical dimensions:
 * 1. riskScore (0-100): How dangerous the observed positive threat indicators are (missing checks add 0 risk).
 * 2. confidence (LOW/MEDIUM/HIGH + 15-95%): How strongly the available verified evidence supports the assessment.
 * 3. coverage (STATIC_ONLY/PARTIAL/HIGH/FULL + 0-100%): How much of the applicable analysis pipeline completed.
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
        Map<String, Integer> initialCategoryScores,
        Map<String, Integer> categoryScores,
        List<ScoreContribution> scoreBreakdown,
        int correlationBonus,
        int suppressedDuplicateCount,
        Map<String, String> verdictThresholds,
        List<String> primaryScoreDrivers,
        String coverage,
        int coverageScore,
        int completedChecks,
        int totalIntendedChecks,
        String coverageRationale,
        List<CoverageCheckItem> coverageChecks,
        List<String> incompleteChecks,
        List<String> assessmentImprovementHints,
        Map<String, String> metricDefinitions
) {
    public RiskAssessment {
        initialCategoryScores = immutableIntMap(initialCategoryScores);
        categoryScores = immutableIntMap(categoryScores);
        scoreBreakdown = scoreBreakdown != null ? List.copyOf(scoreBreakdown) : List.of();
        verdictThresholds = immutableStrMap(verdictThresholds);
        primaryScoreDrivers = primaryScoreDrivers != null ? List.copyOf(primaryScoreDrivers) : List.of();
        coverageChecks = coverageChecks != null ? List.copyOf(coverageChecks) : List.of();
        incompleteChecks = incompleteChecks != null ? List.copyOf(incompleteChecks) : List.of();
        assessmentImprovementHints = assessmentImprovementHints != null ? List.copyOf(assessmentImprovementHints) : List.of();
        metricDefinitions = immutableStrMap(metricDefinitions);
    }

    public RiskAssessment(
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
        this(
                riskScore,
                riskLevel,
                confidence,
                confidenceScore,
                confidenceRationale,
                automatedVerdict,
                executiveSummary,
                categoryScores,
                categoryScores,
                scoreBreakdown,
                0,
                0,
                defaultVerdictThresholds(),
                List.of(),
                coverage,
                coverageScore,
                completedChecks,
                totalIntendedChecks,
                coverageRationale,
                List.of(),
                List.of(),
                List.of(),
                defaultMetricDefinitions()
        );
    }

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

    public static Map<String, String> defaultVerdictThresholds() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("LOW", "0-24 (BENIGN_LOW_RISK when independently verified and Confidence/Coverage >= 50%; otherwise UNVERIFIED_LOW_RISK)");
        m.put("MEDIUM", "25-49 (SUSPICIOUS)");
        m.put("HIGH", "50-74 (HIGHLY_SUSPICIOUS)");
        m.put("CRITICAL", "75-100 (LIKELY_MALICIOUS)");
        return Collections.unmodifiableMap(m);
    }

    public static Map<String, String> defaultMetricDefinitions() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("RISK", "Severity and combination of observed suspicious or malicious indicators (0-100). Missing or unavailable checks add 0 risk.");
        m.put("CONFIDENCE", "Strength, specificity, and independent verification of evidence supporting the conclusion (15-95%). Independent of Risk.");
        m.put("COVERAGE", "Percentage of applicable analysis areas completed with definitive telemetry (0-100%). Non-applicable areas are excluded.");
        return Collections.unmodifiableMap(m);
    }

    private static Map<String, Integer> immutableIntMap(Map<String, Integer> src) {
        if (src == null || src.isEmpty()) return Map.of();
        Map<String, Integer> copy = new LinkedHashMap<>(src);
        return Collections.unmodifiableMap(copy);
    }

    private static Map<String, String> immutableStrMap(Map<String, String> src) {
        if (src == null || src.isEmpty()) return Map.of();
        Map<String, String> copy = new LinkedHashMap<>(src);
        return Collections.unmodifiableMap(copy);
    }

    public record ScoreContribution(
            String findingId,
            String category,
            String severity,
            String title,
            int rawWeight,
            int appliedWeight,
            double diminishingFactor,
            boolean duplicateSuppressed,
            String duplicateOfFindingId,
            List<String> relatedFindingIds,
            String adjustmentNote
    ) {
        public ScoreContribution {
            relatedFindingIds = relatedFindingIds != null ? List.copyOf(relatedFindingIds) : List.of();
        }

        public ScoreContribution(
                String findingId,
                String category,
                String title,
                int rawWeight,
                int appliedWeight,
                String adjustmentNote
        ) {
            this(
                    findingId,
                    category,
                    rawWeight > 0 ? "MEDIUM" : "INFO",
                    title,
                    rawWeight,
                    appliedWeight,
                    rawWeight > 0 ? Math.round((appliedWeight * 100.0) / rawWeight) / 100.0 : 0.0,
                    false,
                    null,
                    List.of(),
                    adjustmentNote
            );
        }
    }
}
