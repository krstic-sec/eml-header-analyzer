package com.eml.analyzer.util;

import com.eml.analyzer.model.AddressInfo;

import java.net.IDN;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class DomainUtils {

    private static final Pattern ANGLE_EMAIL_PATTERN = Pattern.compile("<\\s*([^<>\\s@]+@[^<>\\s@]+)\\s*>");
    private static final Pattern BARE_EMAIL_PATTERN = Pattern.compile("([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,})");

    private static final Set<String> MULTI_PART_TLDS = Set.of(
            "co.uk", "org.uk", "ac.uk", "gov.uk",
            "co.rs", "org.rs", "ac.rs", "edu.rs", "gov.rs", "in.rs",
            "com.au", "net.au", "org.au",
            "com.br", "co.jp", "co.nz", "co.za", "com.tr", "com.mx", "com.cn"
    );

    private DomainUtils() {
    }

    public static AddressInfo parseAddress(String rawValue) {
        if (rawValue == null || rawValue.isBlank()) {
            return AddressInfo.missing();
        }
        String trimmed = rawValue.trim();

        if (trimmed.equals("<>")) {
            return new AddressInfo(trimmed, null, "<> (Null Sender)", null, null, true);
        }

        String email = null;
        String displayName = null;

        Matcher angleMatcher = ANGLE_EMAIL_PATTERN.matcher(trimmed);
        if (angleMatcher.find()) {
            email = angleMatcher.group(1).trim().toLowerCase(Locale.ROOT);
            String before = trimmed.substring(0, angleMatcher.start()).trim();
            if (!before.isEmpty()) {
                displayName = before.replaceAll("^\"|\"$", "").trim();
            }
        } else {
            Matcher bareMatcher = BARE_EMAIL_PATTERN.matcher(trimmed);
            if (bareMatcher.find()) {
                email = bareMatcher.group(1).trim().toLowerCase(Locale.ROOT);
            }
        }

        String domain = extractDomainFromEmail(email);
        String registrableDomain = extractRegistrableDomain(domain);

        return new AddressInfo(trimmed, displayName, email, domain, registrableDomain, true);
    }

    public static String extractDomainFromEmail(String email) {
        if (email == null || !email.contains("@")) {
            return null;
        }
        String raw = email.substring(email.lastIndexOf('@') + 1)
                .replaceAll("[<>\\s\"'()]", "")
                .toLowerCase(Locale.ROOT);
        return raw.isBlank() ? null : raw;
    }

    public static String extractDomainFromMessageId(String messageId) {
        if (messageId == null || !messageId.contains("@")) {
            return null;
        }
        String cleaned = messageId.trim();
        int atIdx = cleaned.lastIndexOf('@');
        if (atIdx < 0 || atIdx == cleaned.length() - 1) {
            return null;
        }
        String domain = cleaned.substring(atIdx + 1)
                .replaceAll("[<>\\s\"'()]", "")
                .toLowerCase(Locale.ROOT);
        return domain.contains(".") ? domain : null;
    }

    public static String extractRegistrableDomain(String domain) {
        if (domain == null || domain.isBlank()) {
            return null;
        }
        String clean = domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain;
        String[] parts = clean.split("\\.");
        if (parts.length <= 2) {
            return clean;
        }
        String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
        if (MULTI_PART_TLDS.contains(lastTwo) && parts.length >= 3) {
            return parts[parts.length - 3] + "." + lastTwo;
        }
        return lastTwo;
    }

    public static boolean isPunycodeOrIdn(String domain) {
        if (domain == null || domain.isBlank()) {
            return false;
        }
        String lower = domain.toLowerCase(Locale.ROOT);
        for (String label : lower.split("\\.")) {
            if (label.startsWith("xn--")) {
                return true;
            }
        }
        for (int i = 0; i < domain.length(); i++) {
            if (domain.charAt(i) > 127) {
                return true;
            }
        }
        return false;
    }

    public static String decodePunycode(String domain) {
        if (domain == null || domain.isBlank()) {
            return domain;
        }
        try {
            return IDN.toUnicode(domain);
        } catch (Exception e) {
            return domain;
        }
    }
}
