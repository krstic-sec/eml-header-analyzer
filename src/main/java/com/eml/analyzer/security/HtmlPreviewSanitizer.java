package com.eml.analyzer.security;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Defense-in-depth HTML preview sanitizer executed AFTER forensic extraction.
 * Prepares untrusted email HTML for rendering inside a sandboxed <iframe sandbox="">:
 * - Caps maximum preview length (256 KB) so malformed megabyte HTML bombs cannot freeze the UI.
 * - Strips active/dangerous elements (<script>, <iframe>, <frame>, <frameset>, <object>, <embed>,
 *   <applet>, <base>, <meta>, <link>, <audio>, <video>, <source>, <foreignObject>).
 * - Strips all inline event handlers (on*=), srcdoc, and formaction attributes.
 * - Neutralizes external network fetches and host filesystem probes (http://, https://, //, file://,
 *   ftp://, UNC paths, cid:) in src/poster/background/xlink:href and CSS url()/@import, replacing
 *   external image sources with an inert inline 1x1 transparent GIF data URI.
 * - Neutralizes dangerous navigation schemes (javascript:, vbscript:, data:, file:) and form submissions.
 */
public final class HtmlPreviewSanitizer {

    public static final int MAX_PREVIEW_CHARS = 256 * 1024;

    private static final String INERT_PIXEL_DATA_URI =
            "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";

    private static final Pattern PAIRED_DANGEROUS_BLOCKS = Pattern.compile(
            "(?is)<(script|object|applet|iframe|frameset|foreignobject)\\b[^>]*>.*?(?:</\\1\\s*>|$)"
    );
    private static final Pattern STANDALONE_DANGEROUS_TAGS = Pattern.compile(
            "(?is)</?(?:script|object|embed|applet|iframe|frame|frameset|base|meta|link|audio|video|source|foreignobject|portal)\\b[^>]*>"
    );
    private static final Pattern INLINE_EVENT_HANDLERS = Pattern.compile(
            "(?is)\\s+on[a-z0-9_-]+\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]+)"
    );
    private static final Pattern SRCDOC_OR_FORMACTION = Pattern.compile(
            "(?is)\\s+(?:srcdoc|formaction)\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]+)"
    );
    private static final Pattern RESOURCE_SRC_ATTR = Pattern.compile(
            "(?is)\\b(src|poster|background|xlink:href|srcset)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))"
    );
    private static final Pattern HREF_OR_ACTION_ATTR = Pattern.compile(
            "(?is)\\b(href|action)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))"
    );
    private static final Pattern CSS_IMPORT_RULE = Pattern.compile(
            "(?is)@import\\s+(?:url\\s*\\([^)]*\\)|\"[^\"]*\"|'[^']*')[^;{]*;?"
    );
    private static final Pattern CSS_URL_FUNC = Pattern.compile(
            "(?is)url\\s*\\(\\s*(?:\"([^\"]*)\"|'([^']*)'|([^)\\s]+))\\s*\\)"
    );

    private HtmlPreviewSanitizer() {
    }

    public static String sanitizeForPreview(String rawHtml) {
        if (rawHtml == null || rawHtml.isBlank()) {
            return null;
        }
        String html = rawHtml.length() > MAX_PREVIEW_CHARS
                ? rawHtml.substring(0, MAX_PREVIEW_CHARS) + "\n<!-- [TRUNCATED AT 256 KB FOR PREVIEW SAFETY] -->"
                : rawHtml;

        // Strip NUL bytes
        html = html.replace("\0", "");

        // 1. Remove paired and standalone active/dangerous tags
        html = PAIRED_DANGEROUS_BLOCKS.matcher(html).replaceAll("");
        html = STANDALONE_DANGEROUS_TAGS.matcher(html).replaceAll("");

        // 2. Remove inline JS event handlers (onload, onerror, onclick, ...) and srcdoc/formaction
        html = INLINE_EVENT_HANDLERS.matcher(html).replaceAll("");
        html = SRCDOC_OR_FORMACTION.matcher(html).replaceAll("");

        // 3. Neutralize external or file:// resource loads in src/poster/background/srcset
        html = rewriteResourceAttributes(html);

        // 4. Neutralize javascript:/vbscript:/data:/file: hrefs and form actions
        html = rewriteHrefAndActionAttributes(html);

        // 5. Neutralize CSS @import and external/file CSS url(...)
        html = CSS_IMPORT_RULE.matcher(html).replaceAll("/* @import blocked */");
        html = rewriteCssUrls(html);

        return html;
    }

    private static String rewriteResourceAttributes(String html) {
        Matcher m = RESOURCE_SRC_ATTR.matcher(html);
        StringBuilder sb = new StringBuilder(html.length());
        while (m.find()) {
            String attrName = m.group(1);
            String val = firstNonNull(m.group(2), m.group(3), m.group(4));
            String trimmed = val != null ? val.trim() : "";
            if ("srcset".equalsIgnoreCase(attrName)) {
                m.appendReplacement(sb, Matcher.quoteReplacement("data-blocked-srcset=\"blocked\""));
            } else if (isSafeInlineImageDataUri(trimmed)) {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group(0)));
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(attrName + "=\"" + INERT_PIXEL_DATA_URI + "\""));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String rewriteHrefAndActionAttributes(String html) {
        Matcher m = HREF_OR_ACTION_ATTR.matcher(html);
        StringBuilder sb = new StringBuilder(html.length());
        while (m.find()) {
            String attrName = m.group(1);
            String val = firstNonNull(m.group(2), m.group(3), m.group(4));
            String normalized = normalizeSchemeProbe(val);
            if ("action".equalsIgnoreCase(attrName)) {
                // Disable live form targets in preview while keeping form controls visible
                m.appendReplacement(sb, Matcher.quoteReplacement("action=\"#\""));
            } else if (normalized.startsWith("javascript:")
                    || normalized.startsWith("vbscript:")
                    || normalized.startsWith("data:")
                    || normalized.startsWith("file:")
                    || normalized.startsWith("\\\\")) {
                m.appendReplacement(sb, Matcher.quoteReplacement(attrName + "=\"#\""));
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group(0)));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String rewriteCssUrls(String html) {
        Matcher m = CSS_URL_FUNC.matcher(html);
        StringBuilder sb = new StringBuilder(html.length());
        while (m.find()) {
            String val = firstNonNull(m.group(1), m.group(2), m.group(3));
            String trimmed = val != null ? val.trim() : "";
            if (isSafeInlineImageDataUri(trimmed)) {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group(0)));
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement("url(\"about:blank\")"));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static boolean isSafeInlineImageDataUri(String uri) {
        if (uri == null || uri.isEmpty()) return false;
        String lower = uri.toLowerCase(Locale.ROOT);
        // Permit only raster data:image/(png|jpeg|jpg|gif|webp);base64,... (reject data:image/svg+xml which can carry scripts!)
        return lower.startsWith("data:image/png;base64,")
                || lower.startsWith("data:image/jpeg;base64,")
                || lower.startsWith("data:image/jpg;base64,")
                || lower.startsWith("data:image/gif;base64,")
                || lower.startsWith("data:image/webp;base64,");
    }

    private static String normalizeSchemeProbe(String val) {
        if (val == null) return "";
        String decoded = decodeHtmlEntitiesForSchemeProbe(val);
        StringBuilder cleaned = new StringBuilder(decoded.length());
        for (int i = 0; i < decoded.length(); i++) {
            char c = decoded.charAt(i);
            if (c > 0x20 && c != '\u007F') {
                cleaned.append(Character.toLowerCase(c));
            }
        }
        return cleaned.toString();
    }

    private static String decodeHtmlEntitiesForSchemeProbe(String input) {
        String s = input
                .replaceAll("(?i)&colon;?", ":")
                .replaceAll("(?i)&tab;?", "\t")
                .replaceAll("(?i)&newline;?", "\n");
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        while (i < s.length()) {
            if (s.charAt(i) == '&' && i + 2 < s.length() && s.charAt(i + 1) == '#') {
                int j = i + 2;
                boolean hex = (s.charAt(j) == 'x' || s.charAt(j) == 'X');
                if (hex) j++;
                int startDigits = j;
                while (j < s.length() && j - startDigits < 7) {
                    char ch = s.charAt(j);
                    boolean ok = hex
                            ? ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))
                            : (ch >= '0' && ch <= '9');
                    if (!ok) break;
                    j++;
                }
                if (j > startDigits) {
                    try {
                        int codePoint = Integer.parseInt(s.substring(startDigits, j), hex ? 16 : 10);
                        if (codePoint > 0 && Character.isValidCodePoint(codePoint)) {
                            out.appendCodePoint(codePoint);
                        }
                    } catch (NumberFormatException ignored) {
                    }
                    i = (j < s.length() && s.charAt(j) == ';') ? j + 1 : j;
                    continue;
                }
            }
            out.append(s.charAt(i));
            i++;
        }
        return out.toString();
    }

    private static String firstNonNull(String a, String b, String c) {
        if (a != null) return a;
        if (b != null) return b;
        return c;
    }
}
