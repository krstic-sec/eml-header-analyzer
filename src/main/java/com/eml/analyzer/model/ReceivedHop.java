package com.eml.analyzer.model;

import java.util.List;

public record ReceivedHop(
        int hopNumber,
        String fromHost,
        String byHost,
        String timestamp,
        Long delaySeconds,
        boolean clockSkewDetected,
        List<IpEntry> ipAddresses,
        List<IpEnrichment> enrichedIps,
        String rawHeader,
        int startLine,
        int endLine
) {}
