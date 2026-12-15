package com.eml.analyzer.model;

public record QrCodeFinding(
        String sourceName,
        String rawPayload,
        String defangedPayload,
        boolean containsUrl,
        String extractedHost
) {}
