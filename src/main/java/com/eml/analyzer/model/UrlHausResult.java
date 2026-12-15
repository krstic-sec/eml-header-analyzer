package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;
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
        String error
) {
    public static UrlHausResult skipped(String queryType, LookupStatus status, String reason) {
        return new UrlHausResult(false, false, status, queryType, status.name(), null, List.of(), null, reason);
    }
}
