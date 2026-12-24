package com.eml.analyzer.model;

import java.util.List;

/**
 * Explicit record of conflicting Threat-Intelligence provider classifications for the same IOC.
 *
 * <p>Individual provider results are preserved without averaging incompatible scores.
 * Note that {@code UNKNOWN} ({@code NO_RESULT}) indicates absence from a database rather than a
 * positive {@code CLEAN} assertion; a disagreement is recorded specifically when at least one
 * provider flags an IOC ({@code MALICIOUS} or {@code SUSPICIOUS}) while at least one other provider
 * actively classifies that same IOC as {@code CLEAN}.
 */
public record ProviderDisagreement(
        String iocType,
        String iocValue,
        String conflictType,
        List<String> adverseProviderSummaries,
        List<String> cleanProviderSummaries,
        List<String> unverifiedOrUnknownSummaries,
        String analyticalGuidance
) {
    public ProviderDisagreement {
        adverseProviderSummaries = adverseProviderSummaries != null ? List.copyOf(adverseProviderSummaries) : List.of();
        cleanProviderSummaries = cleanProviderSummaries != null ? List.copyOf(cleanProviderSummaries) : List.of();
        unverifiedOrUnknownSummaries = unverifiedOrUnknownSummaries != null ? List.copyOf(unverifiedOrUnknownSummaries) : List.of();
    }
}
