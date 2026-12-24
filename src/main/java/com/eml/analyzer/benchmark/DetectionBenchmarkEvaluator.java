package com.eml.analyzer.benchmark;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.EvidenceCorrelation;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.model.RiskAssessment;
import com.eml.analyzer.service.EmlHeaderParserService;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * Repeatable, deterministic Detection Benchmark Evaluator (Phase 4 Section 7).
 * Evaluates a corpus of synthetic {@link BenchmarkScenarioSpec} items without live network dependencies
 * and computes overall and per-group confusion matrices, Precision, Recall, and F1 scores.
 */
public class DetectionBenchmarkEvaluator {

    /**
     * Standard detection cutoff matching EML.FORENSICS verdict thresholds:
     * {@code 0-24 = LOW} (benign/unverified) vs {@code >= 25 = MEDIUM / HIGH / CRITICAL} (suspicious/malicious).
     */
    public static final int DEFAULT_DETECTION_THRESHOLD = 25;

    public BenchmarkSuiteReport evaluate(
            EmlHeaderParserService defaultAnalyzer,
            List<BenchmarkScenarioSpec> corpus
    ) {
        Objects.requireNonNull(defaultAnalyzer, "defaultAnalyzer");
        return evaluate(spec -> defaultAnalyzer.analyze(spec.artifact(), spec.airGapped()), corpus, DEFAULT_DETECTION_THRESHOLD);
    }

    public BenchmarkSuiteReport evaluate(
            Function<BenchmarkScenarioSpec, AnalysisResult> runner,
            List<BenchmarkScenarioSpec> corpus,
            int detectionThreshold
    ) {
        Objects.requireNonNull(runner, "runner");
        Objects.requireNonNull(corpus, "corpus");
        if (detectionThreshold < 1 || detectionThreshold > 100) {
            throw new IllegalArgumentException("detectionThreshold must be in [1, 100]");
        }

        List<BenchmarkCaseOutcome> allOutcomes = new ArrayList<>(corpus.size());
        Map<String, List<BenchmarkCaseOutcome>> byGroup = new LinkedHashMap<>();

        for (BenchmarkScenarioSpec spec : corpus) {
            AnalysisResult res = runner.apply(spec);
            RiskAssessment ra = res.riskAssessment();
            boolean predictedPositive = res.riskScore() >= detectionThreshold;
            String cls;
            if (spec.expectedPositive() && predictedPositive) cls = "TP";
            else if (!spec.expectedPositive() && !predictedPositive) cls = "TN";
            else if (!spec.expectedPositive() && predictedPositive) cls = "FP";
            else cls = "FN";

            List<String> activeIds = res.findings().stream()
                    .filter(f -> f.baseWeight() > 0 && !f.duplicateSuppressed())
                    .map(Finding::id)
                    .toList();
            List<String> suppressedIds = res.findings().stream()
                    .filter(Finding::duplicateSuppressed)
                    .map(Finding::id)
                    .toList();
            List<String> corrGroups = res.correlations().stream()
                    .map(c -> c.correlationGroup() != null ? c.correlationGroup() : c.correlationId())
                    .distinct()
                    .toList();

            BenchmarkCaseOutcome outcome = new BenchmarkCaseOutcome(
                    spec.scenarioId(),
                    spec.scenarioGroup(),
                    spec.description(),
                    spec.expectedPositive(),
                    predictedPositive,
                    cls,
                    res.riskScore(),
                    res.riskLevel(),
                    ra != null ? ra.confidenceScore() : 0,
                    ra != null ? ra.confidence() : "LOW",
                    ra != null ? ra.coverageScore() : 0,
                    ra != null ? ra.coverage() : "PARTIAL",
                    ra != null ? ra.automatedVerdict() : "UNKNOWN",
                    activeIds,
                    suppressedIds,
                    corrGroups
            );
            allOutcomes.add(outcome);
            byGroup.computeIfAbsent(spec.scenarioGroup(), k -> new ArrayList<>()).add(outcome);
        }

        ConfusionMatrix overall = computeMatrix(allOutcomes);
        Map<String, BenchmarkGroupReport> groupReports = new LinkedHashMap<>();
        byGroup.forEach((grp, list) -> groupReports.put(grp, new BenchmarkGroupReport(grp, computeMatrix(list), list)));

        return new BenchmarkSuiteReport(detectionThreshold, overall, groupReports, allOutcomes);
    }

    public static ConfusionMatrix computeMatrix(List<BenchmarkCaseOutcome> outcomes) {
        int tp = 0, tn = 0, fp = 0, fn = 0;
        if (outcomes != null) {
            for (BenchmarkCaseOutcome o : outcomes) {
                switch (o.classificationOutcome()) {
                    case "TP" -> tp++;
                    case "TN" -> tn++;
                    case "FP" -> fp++;
                    case "FN" -> fn++;
                    default -> throw new IllegalStateException("Unexpected classification: " + o.classificationOutcome());
                }
            }
        }
        return new ConfusionMatrix(tp, tn, fp, fn);
    }
}
