package com.eml.analyzer.benchmark;

/**
 * Deterministic binary classification confusion matrix and derived metrics
 * (Phase 4 Section 7.2) with explicit zero-denominator handling.
 */
public record ConfusionMatrix(
        int tp,
        int tn,
        int fp,
        int fn
) {
    public ConfusionMatrix {
        if (tp < 0 || tn < 0 || fp < 0 || fn < 0) {
            throw new IllegalArgumentException("Confusion matrix counts must be non-negative.");
        }
    }

    public int total() {
        return tp + tn + fp + fn;
    }

    /**
     * Precision = TP / (TP + FP). Returns {@code 0.0} when {@code TP + FP == 0}.
     */
    public double precision() {
        int denom = tp + fp;
        return denom == 0 ? 0.0 : (double) tp / denom;
    }

    /**
     * Recall = TP / (TP + FN). Returns {@code 0.0} when {@code TP + FN == 0}.
     */
    public double recall() {
        int denom = tp + fn;
        return denom == 0 ? 0.0 : (double) tp / denom;
    }

    /**
     * F1 = 2 * (Precision * Recall) / (Precision + Recall). Returns {@code 0.0} when {@code Precision + Recall == 0}.
     */
    public double f1Score() {
        double p = precision();
        double r = recall();
        double denom = p + r;
        return denom == 0.0 ? 0.0 : (2.0 * p * r) / denom;
    }

    public double accuracy() {
        int tot = total();
        return tot == 0 ? 0.0 : (double) (tp + tn) / tot;
    }
}
