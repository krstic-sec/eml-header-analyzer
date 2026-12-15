package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;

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
        String error
) {
    public static VirusTotalResult disabled(String targetType, String targetValue) {
        return new VirusTotalResult(false, false, false, LookupStatus.DISABLED, targetType, targetValue, 0, 0, 0, 0, 0, null, "VT_API_KEY not configured");
    }

    public static VirusTotalResult skipped(String targetType, String targetValue, LookupStatus status, String reason) {
        return new VirusTotalResult(true, false, false, status, targetType, targetValue, 0, 0, 0, 0, 0, null, reason);
    }
}
