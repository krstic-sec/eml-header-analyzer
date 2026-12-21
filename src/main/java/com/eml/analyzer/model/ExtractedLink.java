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
        UrlHausResult urlHaus,
        String normalizedUrl,
        String visibleUrl,
        boolean embeddedCredentials,
        boolean entityDecoded,
        boolean percentEncoded,
        boolean defangedInSource
) {
    public ExtractedLink(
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
    ) {
        this(
                rawUrl,
                defangedUrl,
                displayText,
                targetHost,
                displayHost,
                deceptiveMismatch,
                punycodeHost,
                decodedHost,
                sourcePart,
                note,
                urlHaus,
                rawUrl,
                displayHost != null ? displayText : null,
                false,
                false,
                false,
                false
        );
    }
}
