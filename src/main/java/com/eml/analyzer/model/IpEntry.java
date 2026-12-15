package com.eml.analyzer.model;

public record IpEntry(
        String ip,
        String version,
        boolean internal
) {}
