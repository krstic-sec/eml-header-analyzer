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
        String error
) {}
