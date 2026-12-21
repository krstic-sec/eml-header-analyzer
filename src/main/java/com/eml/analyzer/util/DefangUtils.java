package com.eml.analyzer.util;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class DefangUtils {

    private static final Pattern HOST_IN_TEXT_PATTERN = Pattern.compile(
            "(?iu)(?:https?://)?([\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,61}[\\p{L}\\p{N}])?(?:\\.[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,61}[\\p{L}\\p{N}])?)+)(?:/|:|\\?|#|$|\\s)"
    );

    private DefangUtils() {
    }

    public static String defangUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        String trimmed = rawUrl.trim()
                .replace("[.]", ".")
                .replace("(.)", ".")
                .replace("[:]", ":");
        String schemeReplaced = trimmed
                .replaceFirst("(?i)^https://", "hxxps://")
                .replaceFirst("(?i)^http://", "hxxp://")
                .replaceFirst("(?i)^ftp://", "fxp://");

        int schemeIdx = schemeReplaced.indexOf("://");
        if (schemeIdx >= 0) {
            String scheme = schemeReplaced.substring(0, schemeIdx + 3);
            String rest = schemeReplaced.substring(schemeIdx + 3);
            int pathIdx = firstAuthorityTerminator(rest);
            if (pathIdx >= 0) {
                String hostPart = rest.substring(0, pathIdx).replace(".", "[.]");
                String tail = rest.substring(pathIdx);
                return scheme + hostPart + tail;
            }
            return scheme + rest.replace(".", "[.]");
        }
        return schemeReplaced.replace(".", "[.]");
    }

    private static int firstAuthorityTerminator(String rest) {
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                return i;
            }
        }
        return -1;
    }

    public static String extractHost(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        UrlForensicsUtils.ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(rawUrl, false);
        if (parsed != null && parsed.targetAsciiHost() != null && !parsed.targetAsciiHost().isBlank()) {
            return parsed.targetAsciiHost();
        }
        String trimmed = rawUrl.trim();
        try {
            URI uri = URI.create(trimmed.replace(" ", "%20"));
            if (uri.getHost() != null && !uri.getHost().isBlank()) {
                return uri.getHost().toLowerCase(Locale.ROOT);
            }
        } catch (Exception ignored) {
        }
        Matcher m = HOST_IN_TEXT_PATTERN.matcher(trimmed);
        if (m.find()) {
            return m.group(1).toLowerCase(Locale.ROOT);
        }
        return null;
    }

    public static String extractHostIfUrlLikeText(String displayText) {
        UrlForensicsUtils.VisibleAnchorClaim claim = UrlForensicsUtils.inspectVisibleAnchorText(displayText);
        return claim.displayAsciiHost();
    }
}
