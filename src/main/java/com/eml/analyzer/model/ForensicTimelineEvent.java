package com.eml.analyzer.model;

/**
 * Chronological forensic timeline entry explicitly separating:
 * - REPORTED_TIMESTAMP (sender-claimed Date header)
 * - EVENT_TIME (MTA Received hop timestamps)
 * - EXTERNAL_LOOKUP (current live DNS/RDAP/reputation query time — NOT historical delivery evidence)
 * - ANALYSIS_TIME (workbench execution timestamp)
 */
public record ForensicTimelineEvent(
        int sequence,
        String timeCategory,
        String timestamp,
        String actor,
        String summary,
        Long deltaSeconds,
        boolean anomaly,
        String note
) {}
