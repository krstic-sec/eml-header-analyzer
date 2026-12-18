package com.eml.analyzer.model;

import java.util.Map;

/**
 * Strictly separates the three distinct authentication telemetry layers so historical
 * MTA headers, EML.FORENSICS independent verification, and current DNS observations
 * are never conflated.
 */
public record AuthenticationLayerSummary(
        MtaReportedLayer mtaReported,
        IndependentVerificationLayer independentVerification,
        CurrentDnsLayer currentDns
) {
    public record MtaReportedLayer(
            boolean headerPresent,
            String trustedAuthServId,
            AuthState spf,
            AuthState dkim,
            AuthState dmarc,
            AuthState arc,
            String note
    ) {}

    public record IndependentVerificationLayer(
            AuthState spf,
            AuthState dkim,
            AuthState dmarc,
            AuthState arc,
            String note
    ) {}

    public record CurrentDnsLayer(
            boolean queried,
            String targetDomain,
            String spfRecordStatus,
            String dmarcPolicyStatus,
            Map<String, String> dkimSelectorStatuses,
            boolean mxPublished,
            String note
    ) {}
}
