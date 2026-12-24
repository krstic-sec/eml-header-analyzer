package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;

public record RdapDomainInfo(
        String sourceField,
        String domain,
        boolean queried,
        boolean found,
        LookupStatus lookupStatus,
        String registrationDate,
        Long ageDays,
        boolean newlyRegistered,
        String registrar,
        String lookupTimestamp,
        String error,
        boolean cached,
        Long cacheTtlSeconds
) {
    public RdapDomainInfo(
            String sourceField,
            String domain,
            boolean queried,
            boolean found,
            LookupStatus lookupStatus,
            String registrationDate,
            Long ageDays,
            boolean newlyRegistered,
            String registrar,
            String lookupTimestamp,
            String error
    ) {
        this(sourceField, domain, queried, found, lookupStatus, registrationDate,
                ageDays, newlyRegistered, registrar, lookupTimestamp, error, false, null);
    }

    public RdapDomainInfo asStaleFallback(String requestedSourceField, long ageSeconds, String outageReason) {
        return new RdapDomainInfo(
                requestedSourceField, domain, queried, found, LookupStatus.STALE,
                registrationDate, ageDays, newlyRegistered, registrar, lookupTimestamp,
                "Stale cached RDAP record (age " + ageSeconds + "s) retained during registry outage: " + outageReason,
                true, 0L
        );
    }
}
