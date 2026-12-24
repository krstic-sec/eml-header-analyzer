package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.List;

public record UrlHausResult(
        boolean queried,
        boolean listed,
        LookupStatus lookupStatus,
        String queryType,
        String status,
        String threat,
        List<String> tags,
        String referenceUrl,
        String error,
        String lookupTimestamp,
        boolean cached,
        Long cacheTtlSeconds
) {
    public UrlHausResult(
            boolean queried,
            boolean listed,
            LookupStatus lookupStatus,
            String queryType,
            String status,
            String threat,
            List<String> tags,
            String referenceUrl,
            String error
    ) {
        this(queried, listed, lookupStatus, queryType, status, threat, tags, referenceUrl, error,
                DateTimeFormatter.ISO_INSTANT.format(Instant.now()), false, null);
    }

    public UrlHausResult asCachedHit(long remainingTtlSeconds) {
        return new UrlHausResult(
                queried, listed, lookupStatus, queryType, status, threat, tags, referenceUrl, error,
                lookupTimestamp, true, Math.max(0L, remainingTtlSeconds)
        );
    }

    public UrlHausResult asStaleFallback(long ageSeconds, String outageReason) {
        return new UrlHausResult(
                queried, listed, LookupStatus.STALE, queryType, "STALE_" + status, threat, tags, referenceUrl,
                "Stale cached result (age " + ageSeconds + "s, prior=" + lookupStatus + ") retained during provider outage: " + outageReason,
                lookupTimestamp, true, 0L
        );
    }

    public static UrlHausResult skipped(String queryType, LookupStatus status, String reason) {
        return new UrlHausResult(false, false, status, queryType, status.name(), null, List.of(), null, reason);
    }
}
