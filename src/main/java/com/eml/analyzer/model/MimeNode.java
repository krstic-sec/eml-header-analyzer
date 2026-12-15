package com.eml.analyzer.model;

import java.util.List;

public record MimeNode(
        String partId,
        String contentType,
        String disposition,
        String filename,
        String contentId,
        String transferEncoding,
        long sizeBytes,
        List<MimeNode> children
) {}
