package com.eml.analyzer.model;

/**
 * Published DMARC DNS TXT policy discovery record (RFC 7489 Section 6.6.3).
 * Explicitly represents policy discovery only — never conflated with message DMARC pass/fail evaluation.
 */
public record DnsDmarcRecord(
        String queryDomain,
        boolean found,
        String record,
        String policy,
        String subdomainPolicy,
        String pct,
        String rua,
        String status,
        String error,
        String adkim,
        String aspf,
        boolean organizationalFallback
) {
    public DnsDmarcRecord(
            String queryDomain,
            boolean found,
            String record,
            String policy,
            String subdomainPolicy,
            String pct,
            String rua,
            String status,
            String error
    ) {
        this(
                queryDomain, found, record, policy, subdomainPolicy, pct, rua, status, error,
                "r", "r", false
        );
    }
}
