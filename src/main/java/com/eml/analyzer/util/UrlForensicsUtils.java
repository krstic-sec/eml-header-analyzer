package com.eml.analyzer.util;

import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Forensic URL &amp; HTML Entity Inspection Utility (Phase 2 Section 5):
 * - Decodes named, decimal ({@code &#104;}), and hexadecimal ({@code &#x68;}) HTML character references.
 * - Normalizes WHATWG tab/CR/LF obfuscation inside URL attributes and unreserved RFC 3986 percent-encoding.
 * - Detects and refangs defanged URLs ({@code hxxp://}, {@code hxxps://}, {@code [:]}, {@code [.]}, {@code (.)})
 *   for accurate host/IDN analysis while preserving raw evidence and emitting defanged indicators.
 * - Parses URL authority directly to detect embedded credentials ({@code https://brand.com@evil.example/}),
 *   Unicode IDN domains, Punycode ({@code xn--...}), and IPv4/IPv6 literals without relying on {@code URI.getHost()}
 *   (which returns {@code null} on raw Unicode domains).
 */
public final class UrlForensicsUtils {

    private static final Pattern HTML_ENTITY_PATTERN = Pattern.compile(
            "&(?:#[xX]0*([0-9a-fA-F]{1,6})|#0*([0-9]{1,7})|([a-zA-Z][a-zA-Z0-9]{1,15}))(;?)"
    );

    private static final Pattern PERCENT_HEX_PATTERN = Pattern.compile("%([0-9a-fA-F]{2})");

    // Matches standard http(s):// AND defanged hxxp(s):// or http(s)[:]// URLs, including Unicode IDN characters and [.]
    public static final Pattern TEXT_URL_CANDIDATE_PATTERN = Pattern.compile(
            "(?iu)(?:\\b(?:https?|hxxps?)\\s*(?::|\\[:\\])\\s*//[^\\s<>\"'\\)`]+)"
    );

    // Matches bare defanged domains with path or obvious defang markers like login[.]evil[.]example/auth
    public static final Pattern DEFANGED_DOMAIN_URL_PATTERN = Pattern.compile(
            "(?iu)(?<![@/\\w.-])([\\p{L}\\p{N}][\\p{L}\\p{N}-]{0,61}(?:(?:\\[\\.\\]|\\(\\.\\)|\\[dot\\])[\\p{L}\\p{N}][\\p{L}\\p{N}.-]{0,61})+(?:/[^\\s<>\"'\\)`]*)?)"
    );

    // Matches URL-like or domain-like claims inside visible anchor text (ASCII, Unicode IDN, Punycode, or defanged)
    private static final Pattern VISIBLE_URL_CLAIM_PATTERN = Pattern.compile(
            "(?iu)((?:(?:https?|hxxps?)(?::|\\[:\\])//)?(?:[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,61}[\\p{L}\\p{N}])?(?:(?:\\.|\\[\\.\\]|\\(\\.\\))[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,61}[\\p{L}\\p{N}])?)+)(?::\\d{1,5})?(?:/[^\\s<>\"']*)?)"
    );

    private static final Map<String, String> NAMED_ENTITIES;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("amp", "&");
        m.put("lt", "<");
        m.put("gt", ">");
        m.put("quot", "\"");
        m.put("apos", "'");
        m.put("nbsp", " ");
        m.put("colon", ":");
        m.put("sol", "/");
        m.put("bsol", "\\");
        m.put("period", ".");
        m.put("commat", "@");
        m.put("equals", "=");
        m.put("quest", "?");
        m.put("num", "#");
        m.put("percnt", "%");
        m.put("plus", "+");
        m.put("lpar", "(");
        m.put("rpar", ")");
        m.put("lsqb", "[");
        m.put("rsqb", "]");
        m.put("shy", "");
        m.put("zwj", "");
        m.put("zwnj", "");
        NAMED_ENTITIES = Map.copyOf(m);
    }

    private UrlForensicsUtils() {
    }

    public record ParsedUrlInfo(
            String originalRaw,
            String normalizedUrl,
            String defangedUrl,
            String scheme,
            String targetAsciiHost,
            String decodedUnicodeHost,
            String embeddedUserInfo,
            boolean embeddedCredentials,
            boolean punycodeOrIdn,
            boolean entityDecoded,
            boolean percentEncoded,
            boolean defangedInSource
    ) {}

    public record VisibleAnchorClaim(
            String visibleUrl,
            String displayAsciiHost,
            List<String> additionalVisibleUrls
    ) {}

    /**
     * Decodes HTML named, decimal, and hex character entities safely (bounded single pass;
     * rejects NUL, surrogates, and invalid code points).
     */
    public static String decodeHtmlEntities(String input) {
        if (input == null || input.indexOf('&') < 0) {
            return input != null ? input : "";
        }
        Matcher m = HTML_ENTITY_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        int last = 0;
        while (m.find()) {
            sb.append(input, last, m.start());
            String hex = m.group(1);
            String dec = m.group(2);
            String named = m.group(3);
            String semi = m.group(4);

            String replacement = null;
            if (hex != null) {
                replacement = codePointToSafeString(parseCodePoint(hex, 16));
            } else if (dec != null) {
                replacement = codePointToSafeString(parseCodePoint(dec, 10));
            } else if (named != null) {
                String exact = NAMED_ENTITIES.get(named.toLowerCase(Locale.ROOT));
                // Require semicolon for named entities unless legacy &amp / &lt / &gt / &quot / &nbsp
                if (exact != null && (!semi.isEmpty() || isLegacySemicolonOptional(named))) {
                    replacement = exact;
                }
            }

            if (replacement != null) {
                sb.append(replacement);
            } else {
                sb.append(m.group(0));
            }
            last = m.end();
        }
        sb.append(input, last, input.length());
        return sb.toString();
    }

    private static boolean isLegacySemicolonOptional(String name) {
        String l = name.toLowerCase(Locale.ROOT);
        return l.equals("amp") || l.equals("lt") || l.equals("gt") || l.equals("quot") || l.equals("nbsp");
    }

    private static int parseCodePoint(String digits, int radix) {
        try {
            return Integer.parseInt(digits, radix);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String codePointToSafeString(int cp) {
        if (cp <= 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            return null;
        }
        if (cp < 0x20 && cp != '\t' && cp != '\n' && cp != '\r') {
            return "";
        }
        if (cp == 0xAD || cp == 0x200B || cp == 0x200C || cp == 0x200D || cp == 0xFEFF) {
            // Strip zero-width / soft-hyphen obfuscation characters inside HTML text/attributes
            return "";
        }
        return new String(Character.toChars(cp));
    }

    /**
     * Parses and normalizes an untrusted URL attribute or plaintext URL candidate.
     * Returns {@code null} if the string is not an HTTP/HTTPS (or defanged hxxp/hxxps/defanged-domain) URL.
     */
    public static ParsedUrlInfo inspectUrlCandidate(String rawAttributeOrText, boolean allowBareDefangedDomain) {
        if (rawAttributeOrText == null || rawAttributeOrText.isBlank()) {
            return null;
        }
        String trimmedRaw = trimTrailingPunctuation(rawAttributeOrText.trim());
        String entityDecodedStr = decodeHtmlEntities(trimmedRaw);
        boolean entityDecoded = !entityDecodedStr.equals(trimmedRaw);

        // WHATWG URL spec strips ASCII tab, LF, and CR anywhere inside URL attributes
        String strippedWs = entityDecodedStr.replace("\t", "").replace("\r", "").replace("\n", "").trim();
        if (strippedWs.isEmpty()) {
            return null;
        }

        boolean defangedInSource = isDefangedSyntax(strippedWs);
        String refanged = defangedInSource ? refangUrl(strippedWs, allowBareDefangedDomain) : strippedWs;

        // Only inspect http:// and https:// destinations (skip mailto:, tel:, cid:, javascript: which HtmlObfuscation handles)
        String lower = refanged.toLowerCase(Locale.ROOT);
        String scheme;
        String afterScheme;
        if (lower.startsWith("https://")) {
            scheme = "https";
            afterScheme = refanged.substring(8);
        } else if (lower.startsWith("http://")) {
            scheme = "http";
            afterScheme = refanged.substring(7);
        } else {
            return null;
        }

        boolean percentEncoded = PERCENT_HEX_PATTERN.matcher(refanged).find();

        // Split authority vs path/query/fragment (per WHATWG, '/', '\', '?', '#' terminate authority for http/https)
        int authEnd = afterScheme.length();
        for (int i = 0; i < afterScheme.length(); i++) {
            char c = afterScheme.charAt(i);
            if (c == '/' || c == '\\' || c == '?' || c == '#') {
                authEnd = i;
                break;
            }
        }

        String authority = afterScheme.substring(0, authEnd);
        String pathAndTail = afterScheme.substring(authEnd);
        if (pathAndTail.startsWith("\\")) {
            pathAndTail = "/" + pathAndTail.substring(1);
        }

        if (authority.isBlank()) {
            return null;
        }

        // Embedded credentials check: userinfo@host[:port] (last '@' in authority wins per RFC 3986 / WHATWG)
        String userInfo = null;
        boolean embeddedCredentials = false;
        String hostPort = authority;
        int atIdx = authority.lastIndexOf('@');
        if (atIdx >= 0) {
            embeddedCredentials = true;
            userInfo = decodePercentUtf8Safe(authority.substring(0, atIdx));
            hostPort = authority.substring(atIdx + 1);
        }

        if (hostPort.isBlank()) {
            return null;
        }

        // Separate host and optional :port (handling bracketed [IPv6]:port)
        String rawHost;
        String portSuffix = "";
        if (hostPort.startsWith("[")) {
            int closeBracket = hostPort.indexOf(']');
            if (closeBracket < 0) return null;
            rawHost = hostPort.substring(0, closeBracket + 1);
            String rem = hostPort.substring(closeBracket + 1);
            if (rem.startsWith(":")) portSuffix = rem;
        } else {
            int colon = hostPort.indexOf(':');
            if (colon >= 0) {
                rawHost = hostPort.substring(0, colon);
                portSuffix = hostPort.substring(colon);
            } else {
                rawHost = hostPort;
            }
        }

        // Decode any percent-encoding inside hostname (e.g. %65%76%69%6c.example -> evil.example)
        String percentDecodedHost = decodePercentUtf8Safe(rawHost).trim();
        if (percentDecodedHost.endsWith(".")) {
            percentDecodedHost = percentDecodedHost.substring(0, percentDecodedHost.length() - 1);
        }
        if (percentDecodedHost.isEmpty()) {
            return null;
        }

        boolean isIpv6Bracket = percentDecodedHost.startsWith("[") && percentDecodedHost.endsWith("]");
        String asciiHost;
        String unicodeHost;
        boolean punyOrIdn;

        if (isIpv6Bracket) {
            asciiHost = percentDecodedHost.toLowerCase(Locale.ROOT);
            unicodeHost = asciiHost;
            punyOrIdn = false;
        } else {
            boolean hadNonAsciiOrXn = DomainUtils.isPunycodeOrIdn(percentDecodedHost);
            try {
                asciiHost = IDN.toASCII(percentDecodedHost, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
            } catch (Exception e) {
                asciiHost = percentDecodedHost.toLowerCase(Locale.ROOT);
            }
            punyOrIdn = hadNonAsciiOrXn || DomainUtils.isPunycodeOrIdn(asciiHost);
            unicodeHost = punyOrIdn ? DomainUtils.decodePunycode(asciiHost) : asciiHost;
        }

        String normalizedPath = normalizeUnreservedPercentEncoding(pathAndTail);
        String normalizedUrl = scheme + "://" + asciiHost + portSuffix + (normalizedPath.isEmpty() ? "" : normalizedPath);

        // Defang preserving userinfo visibility when embedded credentials exist so analyst immediately sees user@host
        String defangTarget = embeddedCredentials
                ? (scheme + "://" + maskUserInfoPassword(userInfo) + "@" + asciiHost + portSuffix + normalizedPath)
                : normalizedUrl;
        String defanged = DefangUtils.defangUrl(defangTarget);

        return new ParsedUrlInfo(
                trimmedRaw,
                normalizedUrl,
                defanged,
                scheme,
                asciiHost,
                unicodeHost,
                userInfo != null ? maskUserInfoPassword(userInfo) : null,
                embeddedCredentials,
                punyOrIdn,
                entityDecoded,
                percentEncoded,
                defangedInSource
        );
    }

    /**
     * Inspects decoded visible anchor text to extract any explicit URL/domain claims shown to the user,
     * plus any additional URLs if multiple URLs appear inside a single element's text.
     */
    public static VisibleAnchorClaim inspectVisibleAnchorText(String decodedVisibleText) {
        if (decodedVisibleText == null || decodedVisibleText.isBlank()) {
            return new VisibleAnchorClaim(null, null, List.of());
        }
        String clean = decodedVisibleText.replaceAll("\\s+", " ").trim();
        Matcher m = VISIBLE_URL_CLAIM_PATTERN.matcher(clean);
        String primaryVisibleUrl = null;
        String primaryAsciiHost = null;
        List<String> additionalUrls = new ArrayList<>();

        while (m.find()) {
            String cand = trimTrailingPunctuation(m.group(1));
            boolean hasScheme = cand.matches("(?iu)^(?:https?|hxxps?)(?::|\\[:\\])//.*");
            boolean hasDefangDot = cand.contains("[.]") || cand.contains("(.)");

            if (!hasScheme && !hasDefangDot) {
                // Avoid misclassifying filenames like "Quarterly_Report.pdf" or email addresses as URL claims
                int start = m.start(1);
                if (start > 0 && clean.charAt(start - 1) == '@') {
                    continue;
                }
                if (cand.toLowerCase(Locale.ROOT).matches(".*\\.(pdf|doc|docx|xls|xlsx|ppt|pptx|png|jpg|jpeg|gif|txt|csv|zip)$")) {
                    continue;
                }
                // Require a plausible TLD (2..24 letters or xn-- punycode TLD) when scheme is omitted
                int lastDot = cand.lastIndexOf('.');
                if (lastDot < 0) continue;
                String tldPart = cand.substring(lastDot + 1);
                int slash = tldPart.indexOf('/');
                String tldOnly = slash >= 0 ? tldPart.substring(0, slash) : tldPart;
                if (!tldOnly.matches("(?iu)^(?:[\\p{L}]{2,24}|xn--[a-z0-9-]{2,24})$")) {
                    continue;
                }
            }

            String withScheme = hasScheme ? cand : "https://" + cand;
            ParsedUrlInfo parsed = inspectUrlCandidate(withScheme, true);
            if (parsed == null || parsed.targetAsciiHost() == null || !parsed.targetAsciiHost().contains(".")) {
                continue;
            }

            if (primaryVisibleUrl == null) {
                primaryVisibleUrl = cand;
                primaryAsciiHost = parsed.targetAsciiHost();
            } else if (hasScheme || hasDefangDot) {
                additionalUrls.add(cand);
            }
        }
        return new VisibleAnchorClaim(primaryVisibleUrl, primaryAsciiHost, additionalUrls);
    }

    public static boolean isDefangedSyntax(String s) {
        if (s == null) return false;
        String l = s.toLowerCase(Locale.ROOT);
        return l.startsWith("hxxp://") || l.startsWith("hxxps://")
                || l.startsWith("hxxp[:]//") || l.startsWith("hxxps[:]//")
                || l.startsWith("http[:]//") || l.startsWith("https[:]//")
                || l.contains("[.]") || l.contains("(.)") || l.contains("[dot]");
    }

    public static String refangUrl(String raw, boolean allowBareDefangedDomain) {
        String out = raw.trim()
                .replaceAll("(?i)^hxxps\\s*(?::|\\[:\\])\\s*//", "https://")
                .replaceAll("(?i)^hxxp\\s*(?::|\\[:\\])\\s*//", "http://")
                .replaceAll("(?i)^https\\s*\\[:\\]\\s*//", "https://")
                .replaceAll("(?i)^http\\s*\\[:\\]\\s*//", "http://")
                .replace("[.]", ".")
                .replace("(.)", ".")
                .replaceAll("(?i)\\[dot\\]", ".");
        if (allowBareDefangedDomain && !out.toLowerCase(Locale.ROOT).startsWith("http://")
                && !out.toLowerCase(Locale.ROOT).startsWith("https://")) {
            out = "https://" + out;
        }
        return out;
    }

    public static String decodePercentUtf8Safe(String input) {
        if (input == null || input.indexOf('%') < 0) {
            return input != null ? input : "";
        }
        byte[] bytes = MimeParameterDecoder.percentDecodeToBytes(input);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    /**
     * Normalizes percent-encoded RFC 3986 unreserved characters (ALPHA, DIGIT, '-', '.', '_', '~')
     * while keeping reserved delimiters intact so query/path semantics are not altered.
     */
    private static String normalizeUnreservedPercentEncoding(String pathAndTail) {
        if (pathAndTail == null || pathAndTail.indexOf('%') < 0) {
            return pathAndTail != null ? pathAndTail : "";
        }
        Matcher m = PERCENT_HEX_PATTERN.matcher(pathAndTail);
        StringBuilder sb = new StringBuilder(pathAndTail.length());
        int last = 0;
        while (m.find()) {
            sb.append(pathAndTail, last, m.start());
            int val = Integer.parseInt(m.group(1), 16);
            boolean unreserved = (val >= 'A' && val <= 'Z')
                    || (val >= 'a' && val <= 'z')
                    || (val >= '0' && val <= '9')
                    || val == '-' || val == '.' || val == '_' || val == '~';
            if (unreserved) {
                sb.append((char) val);
            } else {
                sb.append('%').append(m.group(1).toUpperCase(Locale.ROOT));
            }
            last = m.end();
        }
        sb.append(pathAndTail, last, pathAndTail.length());
        return sb.toString();
    }

    private static String maskUserInfoPassword(String userInfo) {
        if (userInfo == null) return "";
        int colon = userInfo.indexOf(':');
        if (colon < 0) return userInfo;
        return userInfo.substring(0, colon) + ":[REDACTED]";
    }

    public static String trimTrailingPunctuation(String url) {
        if (url == null) return "";
        int end = url.length();
        while (end > 0) {
            char c = url.charAt(end - 1);
            if (c == '.' || c == ',' || c == ';' || c == ':' || c == '!' || c == '?') {
                end--;
            } else if (c == ')' && countChar(url, 0, end, '(') < countChar(url, 0, end, ')')) {
                end--;
            } else if (c == ']' && !url.substring(0, end).endsWith("[.]")) {
                end--;
            } else {
                break;
            }
        }
        return url.substring(0, end);
    }

    private static int countChar(String s, int from, int to, char target) {
        int c = 0;
        for (int i = from; i < to; i++) {
            if (s.charAt(i) == target) c++;
        }
        return c;
    }
}
