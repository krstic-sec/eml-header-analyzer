package com.eml.analyzer.util;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * RFC 2045, RFC 2047, and RFC 2231 MIME header parameter, encoded-word, and charset decoder.
 * Never mutates raw evidence bytes; operates exclusively on derived metadata strings.
 */
public final class MimeParameterDecoder {

    // RFC 2047 + RFC 2231 §5 language-tagged encoded-word: =?charset[*lang]?encoding?encoded-text?=
    private static final Pattern ENCODED_WORD_PATTERN = Pattern.compile(
            "=\\?([A-Za-z0-9._-]+?)(?:\\*[A-Za-z0-9-]+)?\\?([BbQq])\\?([^?\\s]+)\\?="
    );

    // RFC 2231 continuation parameter name: name*0, name*1*, filename*0*, etc.
    private static final Pattern CONTINUATION_KEY_PATTERN = Pattern.compile(
            "^([a-z0-9_-]+)\\*(\\d+)(\\*?)$"
    );

    private MimeParameterDecoder() {
    }

    public record CharsetResolution(Charset charset, String declaredCharset, boolean supported, boolean explicitlyDeclared) {}

    /**
     * Resolves the {@code charset} parameter from a MIME {@code Content-Type} header safely.
     * Unknown or malformed charset declarations never throw; they record {@code supported = false}
     * and fall back to lossless UTF-8 / ISO-8859-1 decoding.
     */
    public static CharsetResolution resolveCharset(String contentTypeHeader) {
        Map<String, RawParam> params = parseHeaderParameters(contentTypeHeader);
        RawParam csParam = params.get("charset");
        if (csParam == null || csParam.value().isBlank()) {
            return new CharsetResolution(StandardCharsets.UTF_8, null, true, false);
        }
        String declared = csParam.value().trim();
        Charset resolved = lookupCharsetOrNull(declared);
        if (resolved != null) {
            return new CharsetResolution(resolved, declared, true, true);
        }
        return new CharsetResolution(StandardCharsets.UTF_8, declared, false, true);
    }

    /**
     * Decodes a MIME text part's byte payload using its declared {@code Content-Type} charset,
     * falling back losslessly from strict UTF-8 to Windows-1252 / ISO-8859-1 when undeclared or invalid.
     */
    public static String decodePartBytesToText(byte[] bytes, CharsetResolution charsetRes) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        if (charsetRes != null && charsetRes.explicitlyDeclared() && charsetRes.supported()) {
            return new String(bytes, charsetRes.charset());
        }
        try {
            CharBuffer cb = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes));
            return cb.toString();
        } catch (CharacterCodingException e) {
            return new String(bytes, StandardCharsets.ISO_8859_1);
        }
    }

    /**
     * Extracts a MIME part's filename following RFC 6266 / RFC 2183 / RFC 2231 / RFC 2047 precedence:
     * 1. {@code Content-Disposition: filename*} or {@code filename*0..N}
     * 2. {@code Content-Disposition: filename}
     * 3. {@code Content-Type: name*} or {@code name*0..N}
     * 4. {@code Content-Type: name}
     */
    public static String extractFilename(String contentDisposition, String contentType) {
        String fromDisp = extractNamedParameter(contentDisposition, "filename");
        if (fromDisp != null && !fromDisp.isBlank()) {
            return stripControlChars(fromDisp);
        }
        String fromDispName = extractNamedParameter(contentDisposition, "name");
        if (fromDispName != null && !fromDispName.isBlank()) {
            return stripControlChars(fromDispName);
        }
        String fromCt = extractNamedParameter(contentType, "name");
        if (fromCt != null && !fromCt.isBlank()) {
            return stripControlChars(fromCt);
        }
        String fromCtFile = extractNamedParameter(contentType, "filename");
        if (fromCtFile != null && !fromCtFile.isBlank()) {
            return stripControlChars(fromCtFile);
        }
        return null;
    }

    /**
     * Extracts a single MIME header parameter (such as {@code boundary}, {@code filename}, or {@code name}),
     * supporting quoted values, backslash escapes, RFC 2231 {@code param*=charset'lang'%XX},
     * RFC 2231 multi-part continuations ({@code param*0*=...; param*1*=...}), and RFC 2047 encoded-words.
     */
    public static String extractNamedParameter(String headerValue, String targetName) {
        if (headerValue == null || headerValue.isBlank() || targetName == null) {
            return null;
        }
        String target = targetName.toLowerCase(Locale.ROOT);
        Map<String, RawParam> params = parseHeaderParameters(headerValue);

        // 1. Direct RFC 2231 extended parameter (e.g. filename*=UTF-8''...)
        RawParam directExt = params.get(target + "*");
        if (directExt != null) {
            return decodeRfc2231SingleValue(directExt.value());
        }

        // 2. RFC 2231 multi-part continuation parameters (e.g. filename*0*=...; filename*1*=...; filename*2="...")
        TreeMap<Integer, ContinuationSegment> continuations = new TreeMap<>();
        for (Map.Entry<String, RawParam> e : params.entrySet()) {
            Matcher m = CONTINUATION_KEY_PATTERN.matcher(e.getKey());
            if (m.matches() && target.equals(m.group(1))) {
                try {
                    int idx = Integer.parseInt(m.group(2));
                    boolean encoded = "*".equals(m.group(3));
                    continuations.putIfAbsent(idx, new ContinuationSegment(e.getValue().value(), encoded));
                } catch (NumberFormatException ignored) {
                }
            }
        }
        if (!continuations.isEmpty()) {
            return assembleRfc2231Continuations(continuations);
        }

        // 3. Standard parameter (e.g. filename="..." or boundary="..."), with RFC 2047 encoded-word support
        RawParam plain = params.get(target);
        if (plain != null) {
            return "boundary".equals(target) ? plain.value() : decodeEncodedWords(plain.value());
        }
        return null;
    }

    /**
     * Decodes RFC 2047 {@code =?charset?B/Q?...?=} encoded-words inside unstructured or display-name header fields.
     * Adjacent encoded-words separated solely by linear whitespace have intervening whitespace collapsed (RFC 2047 §6.2)
     * and adjacent runs sharing the same charset have their byte buffers merged prior to character decoding so
     * multi-byte UTF-8 sequences split across encoded-words decode cleanly without U+FFFD corruption.
     */
    public static String decodeEncodedWords(String input) {
        if (input == null || !input.contains("=?")) {
            return input;
        }
        Matcher m = ENCODED_WORD_PATTERN.matcher(input);
        List<WordMatch> matches = new ArrayList<>();
        while (m.find()) {
            matches.add(new WordMatch(m.start(), m.end(), m.group(1), m.group(2), m.group(3)));
        }
        if (matches.isEmpty()) {
            return input;
        }

        StringBuilder out = new StringBuilder(input.length());
        int cursor = 0;
        int i = 0;
        while (i < matches.size()) {
            WordMatch first = matches.get(i);
            String between = input.substring(cursor, first.start);
            out.append(between);

            // Group consecutive encoded-words separated ONLY by whitespace
            int j = i;
            while (j + 1 < matches.size()) {
                String gap = input.substring(matches.get(j).end, matches.get(j + 1).start);
                if (gap.chars().allMatch(c -> c == ' ' || c == '\t' || c == '\r' || c == '\n')) {
                    j++;
                } else {
                    break;
                }
            }

            out.append(decodeAdjacentWordGroup(input, matches.subList(i, j + 1)));
            cursor = matches.get(j).end;
            i = j + 1;
        }
        out.append(input.substring(cursor));
        return out.toString();
    }

    private record WordMatch(int start, int end, String charsetName, String encoding, String payload) {}
    private record RawParam(String value, boolean wasQuoted) {}
    private record ContinuationSegment(String value, boolean extended) {}

    private static String decodeAdjacentWordGroup(String original, List<WordMatch> group) {
        StringBuilder sb = new StringBuilder();
        Charset activeCharset = null;
        ByteArrayOutputStream activeBytes = new ByteArrayOutputStream();

        for (WordMatch wm : group) {
            Charset cs = lookupCharsetOrNull(wm.charsetName);
            byte[] decoded = decodeSingleWordBytes(wm.encoding, wm.payload);
            if (cs == null || decoded == null) {
                if (activeCharset != null && activeBytes.size() > 0) {
                    sb.append(new String(activeBytes.toByteArray(), activeCharset));
                    activeBytes.reset();
                }
                activeCharset = null;
                sb.append(original, wm.start, wm.end);
                continue;
            }
            if (activeCharset != null && !activeCharset.equals(cs)) {
                sb.append(new String(activeBytes.toByteArray(), activeCharset));
                activeBytes.reset();
            }
            activeCharset = cs;
            activeBytes.writeBytes(decoded);
        }
        if (activeCharset != null && activeBytes.size() > 0) {
            sb.append(new String(activeBytes.toByteArray(), activeCharset));
        }
        return sb.toString();
    }

    private static byte[] decodeSingleWordBytes(String encoding, String payload) {
        if ("B".equalsIgnoreCase(encoding)) {
            try {
                String clean = payload.replaceAll("\\s+", "");
                int rem = clean.length() % 4;
                if (rem == 2) clean = clean + "==";
                else if (rem == 3) clean = clean + "=";
                else if (rem == 1) return null;
                return Base64.getMimeDecoder().decode(clean);
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        // RFC 2047 §4.2 Q-encoding: '_' -> 0x20, '=XX' -> hex byte
        ByteArrayOutputStream baos = new ByteArrayOutputStream(payload.length());
        byte[] raw = payload.getBytes(StandardCharsets.ISO_8859_1);
        for (int i = 0; i < raw.length; i++) {
            byte b = raw[i];
            if (b == '_') {
                baos.write(' ');
            } else if (b == '=' && i + 2 < raw.length) {
                int hi = Character.digit((char) (raw[i + 1] & 0xFF), 16);
                int lo = Character.digit((char) (raw[i + 2] & 0xFF), 16);
                if (hi >= 0 && lo >= 0) {
                    baos.write((hi << 4) | lo);
                    i += 2;
                } else {
                    baos.write(b);
                }
            } else {
                baos.write(b);
            }
        }
        return baos.toByteArray();
    }

    private static String decodeRfc2231SingleValue(String raw) {
        if (raw == null) return null;
        int q1 = raw.indexOf('\'');
        int q2 = q1 >= 0 ? raw.indexOf('\'', q1 + 1) : -1;
        if (q1 >= 0 && q2 > q1) {
            String csName = raw.substring(0, q1).trim();
            String encodedPart = raw.substring(q2 + 1);
            Charset cs = csName.isEmpty() ? StandardCharsets.UTF_8 : lookupCharsetOrDefault(csName, StandardCharsets.UTF_8);
            byte[] decoded = percentDecodeToBytes(encodedPart);
            return new String(decoded, cs);
        }
        return decodeEncodedWords(raw);
    }

    private static String assembleRfc2231Continuations(TreeMap<Integer, ContinuationSegment> segments) {
        Charset activeCharset = StandardCharsets.UTF_8;
        boolean charsetInitialized = false;
        ByteArrayOutputStream byteBuf = new ByteArrayOutputStream();

        for (ContinuationSegment seg : segments.values()) {
            String val = seg.value();
            if (seg.extended()) {
                String payload = val;
                if (!charsetInitialized) {
                    int q1 = val.indexOf('\'');
                    int q2 = q1 >= 0 ? val.indexOf('\'', q1 + 1) : -1;
                    if (q1 >= 0 && q2 > q1) {
                        String csName = val.substring(0, q1).trim();
                        if (!csName.isEmpty()) {
                            activeCharset = lookupCharsetOrDefault(csName, StandardCharsets.UTF_8);
                        }
                        payload = val.substring(q2 + 1);
                        charsetInitialized = true;
                    }
                }
                byteBuf.writeBytes(percentDecodeToBytes(payload));
            } else {
                String decodedWords = decodeEncodedWords(val);
                byteBuf.writeBytes(decodedWords.getBytes(activeCharset));
            }
        }
        return new String(byteBuf.toByteArray(), activeCharset);
    }

    /**
     * RFC 2231 / RFC 3986 percent-decoding into raw octets.
     * Unlike {@link java.net.URLDecoder}, literal {@code '+'} characters are preserved as {@code '+'}
     * rather than turned into spaces.
     */
    public static byte[] percentDecodeToBytes(String input) {
        if (input == null || input.isEmpty()) {
            return new byte[0];
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(input.length());
        byte[] raw = input.getBytes(StandardCharsets.ISO_8859_1);
        for (int i = 0; i < raw.length; i++) {
            if (raw[i] == '%' && i + 2 < raw.length) {
                int hi = Character.digit((char) (raw[i + 1] & 0xFF), 16);
                int lo = Character.digit((char) (raw[i + 2] & 0xFF), 16);
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            out.write(raw[i]);
        }
        return out.toByteArray();
    }

    /**
     * Quote- and comment-aware semicolon MIME header parameter parser (RFC 2045 §5.1).
     */
    public static Map<String, RawParam> parseHeaderParameters(String headerValue) {
        Map<String, RawParam> result = new LinkedHashMap<>();
        if (headerValue == null || headerValue.isBlank()) {
            return result;
        }
        int firstSemi = findNextUnquotedSemicolon(headerValue, 0);
        if (firstSemi < 0) {
            return result;
        }
        int pos = firstSemi + 1;
        int len = headerValue.length();
        while (pos < len) {
            int nextSemi = findNextUnquotedSemicolon(headerValue, pos);
            String chunk = nextSemi >= 0 ? headerValue.substring(pos, nextSemi) : headerValue.substring(pos);
            pos = nextSemi >= 0 ? nextSemi + 1 : len;

            String uncommented = stripLeadingAndTrailingMimeComments(chunk).trim();
            if (uncommented.isEmpty()) continue;
            int eq = uncommented.indexOf('=');
            if (eq <= 0) continue;

            String key = uncommented.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String rawVal = uncommented.substring(eq + 1).trim();
            boolean quoted = false;
            String cleanVal;
            if (rawVal.length() >= 2 && rawVal.startsWith("\"") && rawVal.endsWith("\"")) {
                quoted = true;
                cleanVal = unescapeQuotedString(rawVal.substring(1, rawVal.length() - 1));
            } else if (rawVal.startsWith("\"")) {
                // Malformed unclosed quote: salvage value safely without crashing
                quoted = true;
                cleanVal = unescapeQuotedString(rawVal.substring(1));
            } else {
                // Strip trailing RFC 5322 comment on unquoted token
                cleanVal = stripLeadingAndTrailingMimeComments(rawVal).trim();
            }
            if (!key.isEmpty()) {
                result.putIfAbsent(key, new RawParam(cleanVal, quoted));
            }
        }
        return result;
    }

    private static int findNextUnquotedSemicolon(String s, int from) {
        boolean inQuotes = false;
        int commentDepth = 0;
        for (int i = from; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length() && (inQuotes || commentDepth > 0)) {
                i++;
                continue;
            }
            if (commentDepth == 0 && c == '"') {
                inQuotes = !inQuotes;
            } else if (!inQuotes) {
                if (c == '(') commentDepth++;
                else if (c == ')' && commentDepth > 0) commentDepth--;
                else if (c == ';' && commentDepth == 0) return i;
            }
        }
        return -1;
    }

    private static String stripLeadingAndTrailingMimeComments(String s) {
        if (s == null || s.indexOf('(') < 0) return s != null ? s : "";
        StringBuilder out = new StringBuilder(s.length());
        boolean inQuotes = false;
        int depth = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                if (depth == 0) out.append(c).append(s.charAt(i + 1));
                i++;
                continue;
            }
            if (depth == 0 && c == '"') {
                inQuotes = !inQuotes;
                out.append(c);
            } else if (!inQuotes && c == '(') {
                depth++;
            } else if (!inQuotes && c == ')' && depth > 0) {
                depth--;
            } else if (depth == 0) {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static String unescapeQuotedString(String inner) {
        if (inner.indexOf('\\') < 0) return inner;
        StringBuilder sb = new StringBuilder(inner.length());
        for (int i = 0; i < inner.length(); i++) {
            char c = inner.charAt(i);
            if (c == '\\' && i + 1 < inner.length()) {
                sb.append(inner.charAt(++i));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static Charset lookupCharsetOrNull(String rawName) {
        if (rawName == null || rawName.isBlank()) return null;
        String clean = rawName.trim().replaceAll("^['\"]+|['\"]+$", "").trim();
        String lower = clean.toLowerCase(Locale.ROOT);
        if ("utf8".equals(lower)) clean = "UTF-8";
        else if ("latin1".equals(lower) || "latin-1".equals(lower)) clean = "ISO-8859-1";
        else if ("cp1252".equals(lower)) clean = "windows-1252";
        else if ("cp1250".equals(lower)) clean = "windows-1250";
        else if ("cp1251".equals(lower)) clean = "windows-1251";
        try {
            return Charset.forName(clean);
        } catch (Exception e) {
            return null;
        }
    }

    private static Charset lookupCharsetOrDefault(String rawName, Charset fallback) {
        Charset cs = lookupCharsetOrNull(rawName);
        return cs != null ? cs : fallback;
    }

    private static String stripControlChars(String s) {
        if (s == null) return null;
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            // Preserve Unicode directional overrides (U+202E, U+202D, U+200F) so RTLO detector catches them,
            // while stripping ASCII control bytes (NUL, CR, LF, etc.)
            if (c >= 0x20 && c != 0x7F) {
                sb.append(c);
            }
        }
        return sb.toString().trim();
    }
}
