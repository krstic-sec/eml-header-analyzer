package com.eml.analyzer.integration;

/**
 * Normalized threat intelligence and DNS lookup status.
 * Unavailable, unconfigured, stale, unknown, or timed-out lookups are never conflated with CLEAN results.
 */
public enum LookupStatus {
    CLEAN,
    MALICIOUS,
    SUSPICIOUS,
    NO_RESULT,
    STALE,
    TIMEOUT,
    LOOKUP_FAILED,
    RATE_LIMITED,
    NOT_APPLICABLE,
    DISABLED,
    AIR_GAPPED;

    public boolean isCompletedTelemetry() {
        return this == CLEAN || this == MALICIOUS || this == SUSPICIOUS || this == NO_RESULT;
    }

    public boolean isUnavailableOrFailed() {
        return this == TIMEOUT || this == LOOKUP_FAILED || this == RATE_LIMITED
                || this == DISABLED || this == AIR_GAPPED;
    }
}
