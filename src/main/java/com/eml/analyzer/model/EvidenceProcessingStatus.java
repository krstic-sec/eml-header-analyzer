package com.eml.analyzer.model;

/**
 * Lifecycle processing state of a locally preserved evidence item.
 */
public enum EvidenceProcessingStatus {
    ACQUIRED,
    ANALYZING,
    ANALYZED,
    ANALYSIS_FAILED,
    ARCHIVED
}
