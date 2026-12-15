package com.eml.analyzer.model;

public record ExtractedLink(
        String rawUrl,
        String defangedUrl,
        String displayText,
        String targetHost,
        String displayHost,
        boolean deceptiveMismatch,
        boolean punycodeHost,
        String decodedHost,
        String sourcePart,
        String note,
        UrlHausResult urlHaus
) {}
