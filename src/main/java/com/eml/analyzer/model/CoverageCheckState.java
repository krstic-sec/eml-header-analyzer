package com.eml.analyzer.model;

/**
 * Explicit execution status for each applicable forensic analysis area in Coverage calculation.
 */
public enum CoverageCheckState {
    COMPLETED,
    FAILED,
    UNAVAILABLE,
    SKIPPED,
    NOT_APPLICABLE
}
