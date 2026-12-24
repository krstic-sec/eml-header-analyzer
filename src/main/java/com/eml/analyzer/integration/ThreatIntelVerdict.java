package com.eml.analyzer.integration;

/**
 * Standardized Phase 4 Threat-Intelligence &amp; External Telemetry classification.
 *
 * <p>Critical analytical invariant: {@link #UNAVAILABLE}, {@link #TIMEOUT}, {@link #ERROR},
 * {@link #UNKNOWN}, {@link #NOT_CHECKED}, and {@link #STALE} must <b>never</b> be interpreted
 * as {@link #CLEAN}.
 */
public enum ThreatIntelVerdict {
    MALICIOUS,
    SUSPICIOUS,
    CLEAN,
    UNKNOWN,
    UNAVAILABLE,
    TIMEOUT,
    ERROR,
    NOT_CHECKED,
    STALE;

    public static ThreatIntelVerdict fromLookupStatus(LookupStatus status, boolean stale) {
        if (stale || status == LookupStatus.STALE) {
            return STALE;
        }
        if (status == null) {
            return UNKNOWN;
        }
        return switch (status) {
            case MALICIOUS -> MALICIOUS;
            case SUSPICIOUS -> SUSPICIOUS;
            case CLEAN -> CLEAN;
            case NO_RESULT -> UNKNOWN;
            case STALE -> STALE;
            case DISABLED, RATE_LIMITED -> UNAVAILABLE;
            case TIMEOUT -> TIMEOUT;
            case LOOKUP_FAILED -> ERROR;
            case AIR_GAPPED, NOT_APPLICABLE -> NOT_CHECKED;
        };
    }

    public boolean isAdverse() {
        return this == MALICIOUS || this == SUSPICIOUS;
    }

    public boolean isClean() {
        return this == CLEAN;
    }
}
