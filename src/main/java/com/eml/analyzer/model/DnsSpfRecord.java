package com.eml.analyzer.model;

import java.util.List;

/**
 * Combines live SPF DNS TXT discovery with independent RFC 7208 policy & client-IP evaluation.
 */
public record DnsSpfRecord(
        String queryDomain,
        boolean found,
        String record,
        String allQualifier,
        String status,
        String error,
        String evaluatedDomain,
        String evaluatedClientIp,
        String evaluationResult,
        String matchedMechanism,
        int dnsLookupCount,
        List<String> unsupportedMechanisms,
        String evaluationNote
) {
    public DnsSpfRecord(
            String queryDomain,
            boolean found,
            String record,
            String allQualifier,
            String status,
            String error
    ) {
        this(
                queryDomain, found, record, allQualifier, status, error,
                queryDomain, null, found ? "POLICY_ONLY" : "NONE", null, 0, List.of(), error
        );
    }
}
