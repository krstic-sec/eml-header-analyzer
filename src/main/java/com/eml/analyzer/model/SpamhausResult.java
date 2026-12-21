package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.List;

public record SpamhausResult(
        String ip,
        boolean checked,
        boolean listed,
        LookupStatus lookupStatus,
        List<String> returnCodes,
        String description,
        String lookupTimestamp,
        boolean cached,
        Long cacheTtlSeconds
) {
    public SpamhausResult(
            String ip,
            boolean checked,
            boolean listed,
            LookupStatus lookupStatus,
            List<String> returnCodes,
            String description
    ) {
        this(ip, checked, listed, lookupStatus, returnCodes, description,
                DateTimeFormatter.ISO_INSTANT.format(Instant.now()), false, null);
    }

    public SpamhausResult asCachedHit(long remainingTtlSeconds) {
        return new SpamhausResult(
                ip, checked, listed, lookupStatus, returnCodes, description,
                lookupTimestamp, true, Math.max(0L, remainingTtlSeconds)
        );
    }
}
