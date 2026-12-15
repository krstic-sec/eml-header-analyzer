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
        UrlHausResult urlHaus
) {}
