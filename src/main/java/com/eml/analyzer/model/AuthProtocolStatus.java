package com.eml.analyzer.model;

public record AuthProtocolStatus(
        String protocol,
        String status,
        String level,
        boolean passed,
        String details,
        String sourceHeader
) {}
