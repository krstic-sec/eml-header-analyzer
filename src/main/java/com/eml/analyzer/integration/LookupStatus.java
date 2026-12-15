package com.eml.analyzer.integration;

/**
 * Normalized threat intelligence and DNS lookup status.
 * Unavailable or failed lookups are never conflated with CLEAN results.
 */
public enum LookupStatus {
    CLEAN,
    MALICIOUS,
    SUSPICIOUS,
    NO_RESULT,
    LOOKUP_FAILED,
    RATE_LIMITED,
    NOT_APPLICABLE,
    DISABLED,
    AIR_GAPPED
}
