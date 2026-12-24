package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;

import java.time.Instant;
import java.time.format.DateTimeFormatter;

public record AbuseIpDbResult(
        boolean enabled,
        boolean queried,
        LookupStatus lookupStatus,
        String ip,
        int abuseConfidenceScore,
        int totalReports,
        String usageType,
        String isp,
        String countryCode,
        boolean isTor,
        String reportUrl,
        String error,
        String lookupTimestamp,
        boolean cached,
        Long cacheTtlSeconds
) {
    public AbuseIpDbResult(
            boolean enabled,
            boolean queried,
            LookupStatus lookupStatus,
            String ip,
            int abuseConfidenceScore,
            int totalReports,
            String usageType,
            String isp,
            String countryCode,
            boolean isTor,
            String reportUrl,
            String error
    ) {
        this(enabled, queried, lookupStatus, ip, abuseConfidenceScore, totalReports,
                usageType, isp, countryCode, isTor, reportUrl, error,
                DateTimeFormatter.ISO_INSTANT.format(Instant.now()), false, null);
    }

    public AbuseIpDbResult asCachedHit(long remainingTtlSeconds) {
        return new AbuseIpDbResult(
                enabled, queried, lookupStatus, ip, abuseConfidenceScore, totalReports,
                usageType, isp, countryCode, isTor, reportUrl, error,
                lookupTimestamp, true, Math.max(0L, remainingTtlSeconds)
        );
    }

    public AbuseIpDbResult asStaleFallback(long ageSeconds, String outageReason) {
        return new AbuseIpDbResult(
                enabled, queried, LookupStatus.STALE, ip, abuseConfidenceScore, totalReports,
                usageType, isp, countryCode, isTor, reportUrl,
                "Stale cached result (age " + ageSeconds + "s, prior=" + lookupStatus + ") retained during provider outage: " + outageReason,
                lookupTimestamp, true, 0L
        );
    }

    public static AbuseIpDbResult disabled(String ip) {
        return new AbuseIpDbResult(false, false, LookupStatus.DISABLED, ip,
                0, 0, null, null, null, false, null, "ABUSEIPDB_API_KEY not configured");
    }

    public static AbuseIpDbResult skipped(String ip, LookupStatus status, String reason) {
        return new AbuseIpDbResult(true, false, status, ip,
                0, 0, null, null, null, false, null, reason);
    }
}
