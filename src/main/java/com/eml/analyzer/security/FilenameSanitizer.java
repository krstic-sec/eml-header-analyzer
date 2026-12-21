package com.eml.analyzer.security;

import java.nio.file.Path;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

public final class FilenameSanitizer {

    private static final Pattern BIDI_AND_CONTROL = Pattern.compile(
            "[\\x00-\\x1F\\x7F-\\x9F\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069]"
    );
    private static final Set<String> WINDOWS_RESERVED_NAMES = Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    );

    private FilenameSanitizer() {
    }

    public static String sanitizeDownloadName(String rawName, String fallback) {
        String safeFallback = (fallback == null || fallback.isBlank()) ? "artifact.eml" : fallback;
        if (rawName == null || rawName.isBlank()) {
            return safeFallback;
        }

        // Strip directional overrides, null bytes, and control characters
        String stripped = BIDI_AND_CONTROL.matcher(rawName).replaceAll("");
        String base = stripped.replace('\\', '/');
        int lastSlash = base.lastIndexOf('/');
        if (lastSlash >= 0) {
            base = base.substring(lastSlash + 1);
        }

        String cleaned = base.replaceAll("[^a-zA-Z0-9._-]", "_")
                .replaceAll("\\.{2,}", "_");
        while (cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        while (cleaned.endsWith(".") || cleaned.endsWith(" ")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        if (cleaned.isBlank()) {
            return safeFallback;
        }

        int dotIdx = cleaned.indexOf('.');
        String stem = (dotIdx >= 0 ? cleaned.substring(0, dotIdx) : cleaned).toUpperCase(Locale.ROOT);
        if (WINDOWS_RESERVED_NAMES.contains(stem)) {
            cleaned = "_" + cleaned;
        }

        return cleaned.length() > 100 ? cleaned.substring(0, 100) : cleaned;
    }

    public static String sanitizeDisplayFilename(String rawName, String fallback) {
        if (rawName == null || rawName.isBlank()) {
            return fallback;
        }
        // Preserve explicit visibility of RTLO marker while stripping control/path characters
        String visibleRtlo = rawName
                .replace("\u202E", "[U+202E]")
                .replace("\u202D", "[U+202D]");
        String noCtrl = BIDI_AND_CONTROL.matcher(visibleRtlo).replaceAll("");
        String base = noCtrl.replace('\\', '/');
        int lastSlash = base.lastIndexOf('/');
        if (lastSlash >= 0) {
            base = base.substring(lastSlash + 1);
        }
        String trimmed = base.trim();
        if (trimmed.isEmpty()) {
            return fallback;
        }
        return trimmed.length() > 180 ? trimmed.substring(0, 180) : trimmed;
    }

    private static final Pattern UUID_V4_OR_CANONICAL = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );

    public static String sanitizeCaseId(String caseId) {
        if (caseId == null || !caseId.matches("^[A-Za-z0-9_-]{4,64}$")) {
            throw new IllegalArgumentException("Invalid case identifier format.");
        }
        String upper = caseId.toUpperCase(Locale.ROOT);
        if (WINDOWS_RESERVED_NAMES.contains(upper)) {
            throw new IllegalArgumentException("Reserved case identifier rejected.");
        }
        return caseId;
    }

    public static String sanitizeEvidenceId(String evidenceId) {
        if (evidenceId == null || evidenceId.isBlank()) {
            throw new IllegalArgumentException("Evidence identifier is required.");
        }
        if (evidenceId.contains("..") || evidenceId.indexOf('/') >= 0 || evidenceId.indexOf('\\') >= 0 || evidenceId.indexOf('\0') >= 0) {
            throw new SecurityException("Path traversal attempt in evidence identifier blocked.");
        }
        String trimmed = evidenceId.trim();
        if (!UUID_V4_OR_CANONICAL.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid evidence identifier format (expected RFC 4122 UUID).");
        }
        return trimmed.toLowerCase(Locale.ROOT);
    }

    public static Path resolveSafeChild(Path baseDir, String filename) {
        if (baseDir == null || filename == null || filename.isBlank()) {
            throw new SecurityException("Invalid target filename.");
        }
        if (filename.indexOf('/') >= 0
                || filename.indexOf('\\') >= 0
                || filename.indexOf(':') >= 0
                || filename.indexOf('\0') >= 0
                || filename.contains("..")) {
            throw new SecurityException("Path traversal attempt blocked.");
        }
        Path normalizedBase = baseDir.toAbsolutePath().normalize();
        Path target = normalizedBase.resolve(filename).normalize();
        if (!target.startsWith(normalizedBase)
                || target.equals(normalizedBase)
                || !Objects.equals(target.getParent(), normalizedBase)) {
            throw new SecurityException("Path traversal attempt blocked.");
        }
        return target;
    }
}
