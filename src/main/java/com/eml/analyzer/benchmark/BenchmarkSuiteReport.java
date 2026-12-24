package com.eml.analyzer.benchmark;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Complete deterministic benchmark execution report across the synthetic corpus and scenario groups.
 */
public record BenchmarkSuiteReport(
        int detectionThreshold,
        ConfusionMatrix overallMatrix,
        Map<String, BenchmarkGroupReport> groupReports,
        List<BenchmarkCaseOutcome> outcomes
) {
    public BenchmarkSuiteReport {
        groupReports = groupReports != null
                ? Collections.unmodifiableMap(new LinkedHashMap<>(groupReports))
                : Map.of();
        outcomes = outcomes != null ? List.copyOf(outcomes) : List.of();
    }

    public String toMarkdownSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("### Detection Benchmark Summary (Threshold: Risk >= ").append(detectionThreshold).append(")\n\n");
        sb.append("| Scope | Total | TP | TN | FP | FN | Precision | Recall | F1 Score |\n");
        sb.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n");
        appendRow(sb, "**OVERALL CORPUS**", overallMatrix);
        groupReports.forEach((grp, rep) -> appendRow(sb, "`" + grp + "`", rep.confusionMatrix()));

        sb.append("\n### Per-Scenario Outcomes\n\n");
        sb.append("| ID | Group | Class | Risk | Confidence | Coverage | Verdict | Active Findings |\n");
        sb.append("| :--- | :---: | :---: | :---: | :---: | :---: | :--- | :--- |\n");
        for (BenchmarkCaseOutcome o : outcomes) {
            String fids = o.activeFindingIds().isEmpty() ? "—" : String.join(", ", o.activeFindingIds());
            sb.append("| `").append(o.scenarioId()).append("`")
                    .append(" | `").append(o.scenarioGroup()).append("`")
                    .append(" | **").append(o.classificationOutcome()).append("**")
                    .append(" | ").append(o.riskScore()).append(" (").append(o.riskLevel()).append(")")
                    .append(" | ").append(o.confidenceScore()).append("% (").append(o.confidenceLevel()).append(")")
                    .append(" | ").append(o.coverageScore()).append("% (").append(o.coverageLevel()).append(")")
                    .append(" | `").append(o.automatedVerdict()).append("`")
                    .append(" | ").append(fids).append(" |\n");
        }
        return sb.toString();
    }

    private static void appendRow(StringBuilder sb, String label, ConfusionMatrix m) {
        sb.append("| ").append(label)
                .append(" | ").append(m.total())
                .append(" | ").append(m.tp())
                .append(" | ").append(m.tn())
                .append(" | ").append(m.fp())
                .append(" | ").append(m.fn())
                .append(String.format(Locale.US, " | %.4f | %.4f | %.4f |\n",
                        m.precision(), m.recall(), m.f1Score()));
    }
}
