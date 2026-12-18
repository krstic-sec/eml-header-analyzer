package com.eml.analyzer.model;

public record AuthProtocolStatus(
        String protocol,
        String status,
        String level,
        boolean passed,
        String details,
        String sourceHeader,
        AuthState standardizedState,
        String provenance
) {
    public AuthProtocolStatus(
            String protocol,
            String status,
            String level,
            boolean passed,
            String details,
            String sourceHeader
    ) {
        this(
                protocol,
                status,
                level,
                passed,
                details,
                sourceHeader,
                AuthState.fromMtaReportedToken(status, sourceHeader != null),
                sourceHeader != null ? "MTA_REPORTED_HEADER" : "NOT_REPORTED_IN_HEADERS"
        );
    }
}
