package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;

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
        String error
) {
    public static AbuseIpDbResult disabled(String ip) {
        return new AbuseIpDbResult(false, false, LookupStatus.DISABLED, ip, 0, 0, null, null, null, false, null, "ABUSEIPDB_API_KEY not configured");
    }

    public static AbuseIpDbResult skipped(String ip, LookupStatus status, String reason) {
        return new AbuseIpDbResult(true, false, status, ip, 0, 0, null, null, null, false, null, reason);
    }
}
