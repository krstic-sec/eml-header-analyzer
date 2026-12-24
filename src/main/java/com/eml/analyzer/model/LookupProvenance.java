package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;
import com.eml.analyzer.integration.ThreatIntelVerdict;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Auditable provenance record for every external DNS, RDAP, DNSBL, and Threat-Intelligence query.
 * Ensures unavailable, unconfigured, unknown, stale, or timed-out sources are explicitly distinguished
 * from clean results and retains per-provider scores, freshness, and metadata.
 */
public record LookupProvenance(
        String lookupType,
        String iocType,
        String queriedValue,
        String dataSource,
        String lookupTimestamp,
        LookupStatus resultState,
        ThreatIntelVerdict standardizedVerdict,
        String returnedResult,
        Integer providerScore,
        Long freshnessSeconds,
        Long ttlSeconds,
        String failureDetail,
        boolean cached,
        boolean stale,
        Map<String, String> sourceMetadata
) {
    public LookupProvenance {
        standardizedVerdict = standardizedVerdict != null
                ? standardizedVerdict
                : ThreatIntelVerdict.fromLookupStatus(resultState, stale);
        iocType = (iocType == null || iocType.isBlank()) ? inferIocType(lookupType) : iocType;
        if (sourceMetadata == null || sourceMetadata.isEmpty()) {
            sourceMetadata = Map.of();
        } else {
            Map<String, String> copy = new LinkedHashMap<>();
            sourceMetadata.forEach((k, v) -> {
                if (k != null && v != null) {
                    copy.put(k, v);
                }
            });
            sourceMetadata = Collections.unmodifiableMap(copy);
        }
    }

    public LookupProvenance(
            String lookupType,
            String queriedValue,
            String dataSource,
            String lookupTimestamp,
            LookupStatus resultState,
            String returnedResult,
            Long freshnessSeconds,
            Long ttlSeconds,
            String failureDetail,
            boolean cached
    ) {
        this(
                lookupType,
                inferIocType(lookupType),
                queriedValue,
                dataSource,
                lookupTimestamp,
                resultState,
                ThreatIntelVerdict.fromLookupStatus(resultState, resultState == LookupStatus.STALE),
                returnedResult,
                null,
                freshnessSeconds,
                ttlSeconds,
                failureDetail,
                cached,
                resultState == LookupStatus.STALE,
                Map.of()
        );
    }

    private static String inferIocType(String lookupType) {
        if (lookupType == null) return "DOMAIN";
        if (lookupType.contains("_IP") || lookupType.startsWith("DNSBL")) return "IP";
        if (lookupType.contains("_URL")) return "URL";
        if (lookupType.contains("_HASH")) return "FILE_HASH";
        if (lookupType.contains("_EMAIL")) return "EMAIL";
        return "DOMAIN";
    }
}
