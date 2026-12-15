package com.eml.analyzer.model;

public record TrackingPixel(
        String defangedUrl,
        String targetHost,
        String reason,
        String rawTagSnippet
) {}
