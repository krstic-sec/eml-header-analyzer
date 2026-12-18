package com.eml.analyzer.model;

public record DnsDkimKeyRecord(
        String selector,
        String domain,
        String queryHost,
        boolean found,
        String record,
        String keyType,
        boolean hasPublicKey,
        String status,
        String error,
        boolean lookupFailed
) {
    public DnsDkimKeyRecord(
            String selector,
            String domain,
            String queryHost,
            boolean found,
            String record,
            String keyType,
            boolean hasPublicKey,
            String status,
            String error
    ) {
        this(selector, domain, queryHost, found, record, keyType, hasPublicKey, status, error, false);
    }
}
