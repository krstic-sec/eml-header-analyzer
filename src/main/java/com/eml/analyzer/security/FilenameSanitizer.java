package com.eml.analyzer.security;

import java.nio.file.Path;

public final class FilenameSanitizer {

    private FilenameSanitizer() {
    }

    public static String sanitizeDownloadName(String rawName, String fallback) {
        if (rawName == null || rawName.isBlank()) {
            return fallback;
        }
        // Strip path separators, null bytes, and control/RTLO characters
        String base = rawName.replace('\\', '/');
        int lastSlash = base.lastIndexOf('/');
        if (lastSlash >= 0) {
            base = base.substring(lastSlash + 1);
        }
        String cleaned = base.replaceAll("[^a-zA-Z0-9._-]", "_");
        while (cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        if (cleaned.isBlank()) {
            return fallback;
        }
        return cleaned.length() > 100 ? cleaned.substring(0, 100) : cleaned;
    }

    public static String sanitizeCaseId(String caseId) {
        if (caseId == null || !caseId.matches("^[A-Za-z0-9_-]{4,64}$")) {
            throw new IllegalArgumentException("Invalid case identifier format.");
        }
        return caseId;
    }

    public static Path resolveSafeChild(Path baseDir, String filename) {
        Path normalizedBase = baseDir.toAbsolutePath().normalize();
        Path target = normalizedBase.resolve(filename).normalize();
        if (!target.startsWith(normalizedBase)) {
            throw new SecurityException("Path traversal attempt blocked.");
        }
        return target;
    }
}
