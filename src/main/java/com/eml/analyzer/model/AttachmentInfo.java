package com.eml.analyzer.model;

public record AttachmentInfo(
        String filename,
        String contentType,
        long sizeBytes,
        String sha256,
        boolean suspicious,
        boolean rtloDetected,
        boolean doubleExtension,
        boolean encryptedZip,
        boolean zipBombDetected,
        String riskNote,
        VirusTotalResult virusTotal,
        UrlHausResult urlHaus,
        String declaredFilename,
        String detectedMimeType,
        boolean contentTypeMismatch,
        boolean duplicateFilename,
        boolean emptyPayload,
        boolean malformedEncoding
) {
    public AttachmentInfo(
            String filename,
            String contentType,
            long sizeBytes,
            String sha256,
            boolean suspicious,
            boolean rtloDetected,
            boolean doubleExtension,
            boolean encryptedZip,
            boolean zipBombDetected,
            String riskNote,
            VirusTotalResult virusTotal,
            UrlHausResult urlHaus
    ) {
        this(
                filename,
                contentType,
                sizeBytes,
                sha256,
                suspicious,
                rtloDetected,
                doubleExtension,
                encryptedZip,
                zipBombDetected,
                riskNote,
                virusTotal,
                urlHaus,
                filename,
                null,
                false,
                false,
                sizeBytes == 0,
                false
        );
    }
}
