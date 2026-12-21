package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;

/**
 * Auditable provenance record for every external DNS, RDAP, GeoIP, and Threat-Intelligence query.
 * Ensures unavailable, unconfigured, or timed-out sources are explicitly distinguished from clean results
 * and keeps current analysis-time observations separate from historical message-header claims.
 */
public record LookupProvenance(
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
) {}
