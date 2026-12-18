package com.eml.analyzer.util;

import com.eml.analyzer.model.HeaderEntry;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class EmailHeaderUtils {

    public static final int MAX_HEADER_COUNT = 1_000;
    public static final int MAX_SINGLE_HEADER_CHARS = 65_536;
    private static final int MAX_RAW_HEADER_LINES = 4_000;

    private static final Pattern HEADER_LINE_PATTERN = Pattern.compile("^([A-Za-z0-9_-]{1,128})[ \\t]*:\\s*(.*)$");

    private EmailHeaderUtils() {
    }

    public record SplitEml(List<HeaderEntry> headers, List<String> rawHeaderLines, String rawBody) {}

    public static SplitEml splitAndExtract(String rawInput) {
        if (rawInput == null || rawInput.isEmpty()) {
            return new SplitEml(List.of(), List.of(), "");
        }
        String normalized = rawInput.replace("\uFEFF", "").replace("\r\n", "\n").replace("\r", "\n");
        String[] lines = normalized.split("\n", -1);

        List<HeaderEntry> headers = new ArrayList<>();
        List<String> rawHeaderLines = new ArrayList<>();

        String currentName = null;
        StringBuilder currentValue = null;
        int currentStartLine = 0;
        int currentEndLine = 0;
        boolean started = false;
        boolean headerCapReached = false;
        int bodyStartIndex = lines.length;

        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (!started && line.trim().isEmpty()) {
                continue;
            }
            if (started && line.isEmpty()) {
                bodyStartIndex = i + 1;
                break;
            }

            if (headerCapReached) {
                // Drain excess header lines until the blank separator line without unbounded list allocation
                continue;
            }

            if (currentName != null && (line.startsWith(" ") || line.startsWith("\t"))) {
                if (rawHeaderLines.size() < MAX_RAW_HEADER_LINES) {
                    rawHeaderLines.add(truncateLine(line));
                    currentEndLine = rawHeaderLines.size();
                }
                appendBoundedHeaderValue(currentValue, line.trim());
                continue;
            }

            Matcher matcher = HEADER_LINE_PATTERN.matcher(line);
            if (matcher.matches()) {
                if (currentName != null) {
                    headers.add(new HeaderEntry(currentName, currentValue.toString().trim(), currentStartLine, currentEndLine));
                    currentName = null;
                    currentValue = null;
                }
                started = true;
                if (headers.size() >= MAX_HEADER_COUNT || rawHeaderLines.size() >= MAX_RAW_HEADER_LINES) {
                    headerCapReached = true;
                    continue;
                }
                rawHeaderLines.add(truncateLine(line));
                int lineNo = rawHeaderLines.size();
                currentName = matcher.group(1).trim();
                String initialVal = matcher.group(2).trim();
                currentValue = new StringBuilder(Math.min(initialVal.length(), 256));
                appendBoundedHeaderValue(currentValue, initialVal);
                currentStartLine = lineNo;
                currentEndLine = lineNo;
            } else if (!started) {
                if (line.startsWith("From ")) {
                    continue;
                }
                // RFC 2046 headerless MIME body part (or headerless text): treat remaining lines as body
                bodyStartIndex = i;
                break;
            } else {
                bodyStartIndex = i;
                break;
            }
        }

        if (currentName != null && headers.size() < MAX_HEADER_COUNT) {
            headers.add(new HeaderEntry(currentName, currentValue.toString().trim(), currentStartLine, currentEndLine));
        }

        StringBuilder body = new StringBuilder();
        for (int i = bodyStartIndex; i < lines.length; i++) {
            if (i > bodyStartIndex) {
                body.append('\n');
            }
            body.append(lines[i]);
        }

        return new SplitEml(headers, rawHeaderLines, body.toString());
    }

    private static void appendBoundedHeaderValue(StringBuilder sb, String segment) {
        if (segment == null || segment.isEmpty() || sb.length() >= MAX_SINGLE_HEADER_CHARS) {
            return;
        }
        if (sb.length() > 0) {
            sb.append(' ');
        }
        int remaining = MAX_SINGLE_HEADER_CHARS - sb.length();
        if (remaining <= 0) {
            return;
        }
        if (segment.length() <= remaining) {
            sb.append(segment);
        } else {
            sb.append(segment, 0, remaining);
        }
    }

    private static String truncateLine(String line) {
        return line.length() > MAX_SINGLE_HEADER_CHARS ? line.substring(0, MAX_SINGLE_HEADER_CHARS) : line;
    }

    public static List<HeaderEntry> extractHeaders(String rawInput) {
        return splitAndExtract(rawInput).headers();
    }

    public static HeaderEntry findFirstHeaderEntry(List<HeaderEntry> headers, String name) {
        for (HeaderEntry entry : headers) {
            if (entry.name().equalsIgnoreCase(name)) {
                return entry;
            }
        }
        return null;
    }

    public static String findFirstHeader(List<HeaderEntry> headers, String name) {
        HeaderEntry entry = findFirstHeaderEntry(headers, name);
        return entry != null ? entry.value() : null;
    }

    public static List<HeaderEntry> findAllHeaderEntries(List<HeaderEntry> headers, String name) {
        List<HeaderEntry> matches = new ArrayList<>();
        for (HeaderEntry entry : headers) {
            if (entry.name().equalsIgnoreCase(name)) {
                matches.add(entry);
            }
        }
        return matches;
    }

    public static List<String> findAllHeaders(List<HeaderEntry> headers, String name) {
        List<String> values = new ArrayList<>();
        for (HeaderEntry entry : headers) {
            if (entry.name().equalsIgnoreCase(name)) {
                values.add(entry.value());
            }
        }
        return values;
    }

    public static List<Integer> lineRange(HeaderEntry entry) {
        if (entry == null || entry.startLine() <= 0) {
            return List.of();
        }
        List<Integer> lines = new ArrayList<>();
        for (int i = entry.startLine(); i <= entry.endLine(); i++) {
            lines.add(i);
        }
        return lines;
    }

    public static String sha256Hex(String input) {
        return sha256Hex(input.getBytes(StandardCharsets.UTF_8));
    }

    public static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(bytes);
            StringBuilder hex = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", e);
        }
    }
}
