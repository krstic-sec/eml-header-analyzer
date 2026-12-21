package com.eml.analyzer.util;

import com.eml.analyzer.model.AddressInfo;
import com.google.common.collect.ImmutableList;
import com.google.common.net.InternetDomainName;

import java.net.IDN;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class DomainUtils {

    /**
     * Policy toggle documenting that {@link #extractRegistrableDomain(String)} resolves organizational /
     * registrable domains ({@code eTLD+1}) exclusively against the ICANN Registry section of the Mozilla
     * Public Suffix List ({@link InternetDomainName#topDomainUnderRegistrySuffix()}) rather than the
     * {@code PRIVATE} multi-tenant hosting section ({@code withgoogle.com}, {@code appspot.com}, etc.).
     */
    public static final boolean PSL_PRIVATE_SECTION_ENABLED = false;

    private static final int MAX_DOMAIN_ASCII_LENGTH = 253;

    private static final Pattern ANGLE_EMAIL_PATTERN = Pattern.compile("<\\s*([^<>\\s@]+@[^<>\\s@]+)\\s*>");
    private static final Pattern BARE_EMAIL_PATTERN = Pattern.compile(
            "(?iu)([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[\\p{L}\\p{N}.-]+\\.[\\p{L}\\p{N}-]{2,})"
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
                String unquoted = before.replaceAll("^\"|\"$", "").trim();
                displayName = MimeParameterDecoder.decodeEncodedWords(unquoted).trim();
            }
        } else {
            String decoded = MimeParameterDecoder.decodeEncodedWords(trimmed);
            Matcher bareMatcher = BARE_EMAIL_PATTERN.matcher(decoded);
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
        if (raw.endsWith(".")) {
            raw = raw.substring(0, raw.length() - 1);
        }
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

    /**
     * Resolves the registrable / organizational domain ({@code eTLD+1}) using Guava's embedded
     * Mozilla Public Suffix List ({@link InternetDomainName}) against the ICANN Registry section
     * ({@link #PSL_PRIVATE_SECTION_ENABLED} {@code == false}), falling back to Mozilla PSL Algorithm
     * Rule #2 (prevailing {@code *} rule: last two labels) for unlisted / reserved TLDs such as {@code .example}.
     *
     * @param domain candidate hostname or domain (ASCII, Punycode {@code xn--}, or raw Unicode IDN)
     * @return lowercase ASCII {@code eTLD+1}, or {@code null} if {@code domain} is null/blank, malformed,
     *         an IP literal, a single-label hostname, or a bare public suffix itself
     */
    public static String extractRegistrableDomain(String domain) {
        if (domain == null) {
            return null;
        }
        String trimmed = domain.trim();
        if (trimmed.isEmpty()) {
            return null;
        }

        // Normalize Unicode fullwidth/ideographic label separators before structural dot checks
        String dotNormalized = normalizeUnicodeDots(trimmed);

        // Reject whitespace, control characters, and URL/email/port/path delimiters
        for (int i = 0; i < dotNormalized.length(); i++) {
            char c = dotNormalized.charAt(i);
            if (c <= 0x20 || c == 0x7F || Character.isWhitespace(c) || isDisallowedDomainDelimiter(c)) {
                return null;
            }
        }

        // Reject leading dot, double trailing dots, or empty internal labels (consecutive dots)
        if (dotNormalized.startsWith(".") || dotNormalized.endsWith("..") || dotNormalized.contains("..")) {
            return null;
        }

        // Strip at most one trailing FQDN root dot
        String candidate = dotNormalized.endsWith(".")
                ? dotNormalized.substring(0, dotNormalized.length() - 1)
                : dotNormalized;
        if (candidate.isEmpty()) {
            return null;
        }

        String ascii;
        try {
            ascii = IDN.toASCII(candidate, IDN.ALLOW_UNASSIGNED | IDN.USE_STD3_ASCII_RULES)
                    .toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return null;
        }

        if (ascii.isEmpty()
                || ascii.length() > MAX_DOMAIN_ASCII_LENGTH
                || ascii.startsWith(".")
                || ascii.endsWith(".")
                || ascii.contains("..")) {
            return null;
        }

        String[] labels = ascii.split("\\.", -1);
        if (labels.length < 2) {
            return null;
        }

        // Reject IPv4 literals and any domain with an all-numeric top-level label (RFC 1123 / RFC 3696)
        if (isAllAsciiDigits(labels[labels.length - 1])) {
            return null;
        }

        // Explicitly verify every Punycode (xn--) label decodes to non-ASCII and round-trips cleanly
        // (java.net.IDN.toUnicode silently returns malformed xn-- labels unchanged instead of throwing)
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) {
                return null;
            }
            if (label.startsWith("xn--") && !isValidPunycodeLabel(label)) {
                return null;
            }
        }

        if (!InternetDomainName.isValid(ascii)) {
            return null;
        }

        InternetDomainName parsed = InternetDomainName.from(ascii);

        // Bare ICANN registry suffix (e.g. "com", "co.uk", "co.rs", "bar.ck", "ward.kawasaki.jp") -> not registrable
        if (parsed.isRegistrySuffix()) {
            return null;
        }

        if (parsed.isTopDomainUnderRegistrySuffix() || parsed.isUnderRegistrySuffix()) {
            return parsed.topDomainUnderRegistrySuffix().toString();
        }

        // Unlisted / synthetic / RFC 2606 reserved TLD (e.g. ".example", ".invalid", ".test"):
        // Apply Mozilla PSL Algorithm Rule #2 (prevailing "*" wildcard rule -> last two labels).
        ImmutableList<String> parts = parsed.parts();
        int n = parts.size();
        return n >= 2 ? parts.get(n - 2) + "." + parts.get(n - 1) : null;
    }

    private static String normalizeUnicodeDots(String input) {
        StringBuilder sb = null;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '\u3002' || c == '\uFF0E' || c == '\uFF61') {
                if (sb == null) {
                    sb = new StringBuilder(input.length());
                    sb.append(input, 0, i);
                }
                sb.append('.');
            } else if (sb != null) {
                sb.append(c);
            }
        }
        return sb != null ? sb.toString() : input;
    }

    private static boolean isDisallowedDomainDelimiter(char c) {
        return switch (c) {
            case '@', '/', '\\', ':', '?', '#', '[', ']', '<', '>', '"', '\'', '(', ')', ',', ';' -> true;
            default -> false;
        };
    }

    private static boolean isAllAsciiDigits(String label) {
        if (label.isEmpty()) {
            return false;
        }
        for (int i = 0; i < label.length(); i++) {
            char c = label.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isValidPunycodeLabel(String asciiLabel) {
        if (asciiLabel.length() <= 4) {
            return false;
        }
        try {
            String unicode = IDN.toUnicode(asciiLabel, IDN.ALLOW_UNASSIGNED);
            if (unicode.equalsIgnoreCase(asciiLabel)) {
                return false;
            }
            boolean hasNonAscii = false;
            for (int i = 0; i < unicode.length(); i++) {
                if (unicode.charAt(i) > 0x7F) {
                    hasNonAscii = true;
                    break;
                }
            }
            if (!hasNonAscii) {
                return false;
            }
            String roundTrip = IDN.toASCII(unicode, IDN.ALLOW_UNASSIGNED | IDN.USE_STD3_ASCII_RULES)
                    .toLowerCase(Locale.ROOT);
            return asciiLabel.equals(roundTrip);
        } catch (IllegalArgumentException e) {
            return false;
        }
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

    public static String toAsciiDomain(String domain) {
        if (domain == null || domain.isBlank()) {
            return domain;
        }
        try {
            return IDN.toASCII(domain.trim(), IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return domain.trim().toLowerCase(Locale.ROOT);
        }
    }

    public static String decodePunycode(String domain) {
        if (domain == null || domain.isBlank()) {
            return domain;
        }
        try {
            String ascii = IDN.toASCII(domain.trim(), IDN.ALLOW_UNASSIGNED);
            return IDN.toUnicode(ascii);
        } catch (Exception e) {
            return domain;
        }
    }
}
