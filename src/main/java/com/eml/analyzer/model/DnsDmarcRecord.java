package com.eml.analyzer.model;

public record DnsDmarcRecord(
        String queryDomain,
        boolean found,
        String record,
        String policy,
        String subdomainPolicy,
        String pct,
        String rua,
        String status,
        String error
) {}
