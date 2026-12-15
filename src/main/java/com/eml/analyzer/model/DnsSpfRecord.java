package com.eml.analyzer.model;

import java.util.List;

public record DnsSpfRecord(
        String queryDomain,
        boolean found,
        String record,
        String allQualifier,
        String status,
        String error
) {}
