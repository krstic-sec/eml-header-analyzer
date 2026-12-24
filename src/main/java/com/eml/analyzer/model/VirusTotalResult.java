package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;

import java.time.Instant;
import java.time.format.DateTimeFormatter;

public record VirusTotalResult(
        boolean enabled,
        boolean queried,
        boolean found,
        LookupStatus lookupStatus,
        String targetType,
        String targetValue,
        int malicious,
        int suspicious,
        int harmless,
        int undetected,
        int totalEngines,
        String reportUrl,
        String error,
        String lookupTimestamp,
        boolean cached,
        Long cacheTtlSeconds
) {
    public VirusTotalResult(
            boolean enabled,
            boolean queried,
            boolean found,
            LookupStatus lookupStatus,
            String targetType,
            String targetValue,
            int malicious,
            int suspicious,
            int harmless,
            int undetected,
            int totalEngines,
            String reportUrl,
            String error
    ) {
        this(enabled, queried, found, lookupStatus, targetType, targetValue,
                malicious, suspicious, harmless, undetected, totalEngines, reportUrl, error,
                DateTimeFormatter.ISO_INSTANT.format(Instant.now()), false, null);
    }

    public VirusTotalResult asCachedHit(long remainingTtlSeconds) {
        return new VirusTotalResult(
                enabled, queried, found, lookupStatus, targetType, targetValue,
                malicious, suspicious, harmless, undetected, totalEngines, reportUrl, error,
                lookupTimestamp, true, Math.max(0L, remainingTtlSeconds)
        );
    }

    public VirusTotalResult asStaleFallback(long ageSeconds, String outageReason) {
        return new VirusTotalResult(
                enabled, queried, found, LookupStatus.STALE, targetType, targetValue,
                malicious, suspicious, harmless, undetected, totalEngines, reportUrl,
                "Stale cached result (age " + ageSeconds + "s, prior=" + lookupStatus + ") retained during provider outage: " + outageReason,
                lookupTimestamp, true, 0L
        );
    }

    public static VirusTotalResult disabled(String targetType, String targetValue) {
        return new VirusTotalResult(false, false, false, LookupStatus.DISABLED, targetType, targetValue,
                0, 0, 0, 0, 0, null, "VT_API_KEY not configured");
    }

    public static VirusTotalResult skipped(String targetType, String targetValue, LookupStatus status, String reason) {
        return new VirusTotalResult(true, false, false, status, targetType, targetValue,
                0, 0, 0, 0, 0, null, reason);
    }
}
