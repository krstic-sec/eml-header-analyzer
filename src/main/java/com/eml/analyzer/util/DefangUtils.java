package com.eml.analyzer.util;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class DefangUtils {

    private static final Pattern HOST_IN_TEXT_PATTERN = Pattern.compile(
            "(?i)(?:https?://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?:/|:|\\?|#|$|\\s)"
    );

    private DefangUtils() {
    }

    public static String defangUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        String trimmed = rawUrl.trim();
        String schemeReplaced = trimmed
                .replaceFirst("(?i)^https://", "hxxps://")
                .replaceFirst("(?i)^http://", "hxxp://")
                .replaceFirst("(?i)^ftp://", "fxp://");

        // Defang dots in authority/host and full URL safely
        int schemeIdx = schemeReplaced.indexOf("://");
        if (schemeIdx >= 0) {
            String scheme = schemeReplaced.substring(0, schemeIdx + 3);
            String rest = schemeReplaced.substring(schemeIdx + 3);
            int pathIdx = rest.indexOf('/');
            if (pathIdx >= 0) {
                String hostPart = rest.substring(0, pathIdx).replace(".", "[.]");
                String tail = rest.substring(pathIdx);
                return scheme + hostPart + tail;
            }
            return scheme + rest.replace(".", "[.]");
        }
        return schemeReplaced.replace(".", "[.]");
    }

    public static String extractHost(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        String trimmed = rawUrl.trim();
        try {
            URI uri = URI.create(trimmed.replace(" ", "%20"));
            if (uri.getHost() != null && !uri.getHost().isBlank()) {
                return uri.getHost().toLowerCase(Locale.ROOT);
            }
        } catch (Exception ignored) {
            // Fall through to regex extraction
        }
        Matcher m = HOST_IN_TEXT_PATTERN.matcher(trimmed);
        if (m.find()) {
            return m.group(1).toLowerCase(Locale.ROOT);
        }
        return null;
    }

    public static String extractHostIfUrlLikeText(String displayText) {
        if (displayText == null || displayText.isBlank()) {
            return null;
        }
        String clean = displayText.replaceAll("\\s+", " ").trim();
        // Only treat anchor text as claiming a destination if it contains a scheme or looks like a domain/URL
        if (!clean.matches("(?i).*(https?://|\\b[a-z0-9-]+\\.[a-z]{2,}(?:/.*)?\\b).*")) {
            return null;
        }
        Matcher m = HOST_IN_TEXT_PATTERN.matcher(clean);
        if (m.find()) {
            String candidate = m.group(1).toLowerCase(Locale.ROOT);
            // Ignore obvious file extensions like invoice.pdf when no scheme is present
            if (!clean.toLowerCase(Locale.ROOT).contains("http") && candidate.matches(".*\\.(pdf|doc|docx|xls|xlsx|png|jpg|jpeg|gif|txt)$")) {
                return null;
            }
            return candidate;
        }
        return null;
    }
}
