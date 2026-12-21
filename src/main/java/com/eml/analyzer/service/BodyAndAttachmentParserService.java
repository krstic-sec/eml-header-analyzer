package com.eml.analyzer.service;

import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.HeaderEntry;
import com.eml.analyzer.model.HtmlObfuscationFinding;
import com.eml.analyzer.model.MimeNode;
import com.eml.analyzer.model.QrCodeFinding;
import com.eml.analyzer.model.TrackingPixel;
import com.eml.analyzer.security.ArchiveSafetyGuard;
import com.eml.analyzer.security.FilenameSanitizer;
import com.eml.analyzer.security.HtmlPreviewSanitizer;
import com.eml.analyzer.util.DefangUtils;
import com.eml.analyzer.util.DomainUtils;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.eml.analyzer.util.MimeParameterDecoder;
import com.eml.analyzer.util.MimeParameterDecoder.CharsetResolution;
import com.eml.analyzer.util.UrlForensicsUtils;
import com.eml.analyzer.util.UrlForensicsUtils.ParsedUrlInfo;
import com.eml.analyzer.util.UrlForensicsUtils.VisibleAnchorClaim;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.LuminanceSource;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.NotFoundException;
import com.google.zxing.Result;
import com.google.zxing.client.j2se.BufferedImageLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class BodyAndAttachmentParserService {

    private static final Logger log = LoggerFactory.getLogger(BodyAndAttachmentParserService.class);

    public static final int MAX_MIME_DEPTH = 8;
    public static final int MAX_PARTS_PER_MULTIPART = 100;
    public static final int MAX_TOTAL_MIME_PARTS = 250;
    public static final int MAX_ATTACHMENTS = 50;
    public static final int MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024;
    public static final int MAX_QR_IMAGE_DIMENSION = 4096;
    public static final long MAX_QR_IMAGE_PIXELS = 9_000_000L;
    public static final int MAX_HTML_INSPECT_CHARS = 512 * 1024;

    private static final Pattern VALID_MIME_TYPE_SYNTAX = Pattern.compile(
            "^[a-z0-9!#$&\\-^_.+]{1,64}/[a-z0-9!#$&\\-^_.+]{1,64}$"
    );

    // Closed <a ...>inner</a> anchor pattern (supports multiline attributes and single/double/unquoted href)
    private static final Pattern CLOSED_ANCHOR_PATTERN = Pattern.compile(
            "(?is)<a\\b([^>]{0,4096}?)>(.{0,8192}?)</a\\s*>"
    );
    // Generic HTML opening tag scanner for unclosed <a>, <area>, <form>, <button>, <iframe>, <meta>, multi-attribute elements
    private static final Pattern ANY_HTML_TAG_PATTERN = Pattern.compile(
            "(?is)<([a-z][a-z0-9:-]{0,24})\\b([^>]{0,4096}?)/?>"
    );
    // Generic attribute key=value extractor (handles double quotes, single quotes, and unquoted tokens across newlines)
    private static final Pattern HTML_ATTR_KV_PATTERN = Pattern.compile(
            "(?is)([a-zA-Z_:][a-zA-Z0-9_.:-]{0,63})\\s*=\\s*(?:\"([^\"]{0,4096})\"|'([^']{0,4096})'|([^\\s\"'=<>`]{1,4096}))"
    );
    private static final Pattern META_REFRESH_URL_PATTERN = Pattern.compile(
            "(?is)\\burl\\s*=\\s*(?:\"([^\"]+)\"|'([^']+)'|([^;\\s\"']+))"
    );

    private static final Pattern IMG_TAG_PATTERN = Pattern.compile("(?is)<img\\b([^>]{0,4096}?)>");
    private static final Pattern SRC_ATTR_PATTERN = Pattern.compile("(?is)\\bsrc\\s*=\\s*(?:\"([^\"]+)\"|'([^']+)'|([^\\s>]+))");
    private static final Pattern ALT_ATTR_PATTERN = Pattern.compile("(?is)\\balt\\s*=\\s*(?:\"([^\"]{0,1024})\"|'([^']{0,1024})'|([^\\s>]{1,256}))");
    private static final Pattern WIDTH_ATTR_PATTERN = Pattern.compile("(?i)\\bwidth\\s*=\\s*['\"]?(\\d+)(?:px)?['\"]?");
    private static final Pattern HEIGHT_ATTR_PATTERN = Pattern.compile("(?i)\\bheight\\s*=\\s*['\"]?(\\d+)(?:px)?['\"]?");
    private static final Pattern STYLE_ATTR_PATTERN = Pattern.compile("(?is)\\bstyle\\s*=\\s*(?:\"([^\"]+)\"|'([^']+)')");
    private static final Pattern HTML_TAG_STRIP = Pattern.compile("(?is)<(script|style)[^>]*>.*?</\\1>|<[^>]+>");

    private static final Pattern FORM_PATTERN = Pattern.compile("(?is)<form\\b[^>]*>");
    private static final Pattern PASSWORD_INPUT_PATTERN = Pattern.compile("(?is)<input\\b[^>]*type\\s*=\\s*['\"]?password['\"]?[^>]*>");
    private static final Pattern SCRIPT_TAG_PATTERN = Pattern.compile("(?is)<script\\b[^>]*>");
    private static final Pattern DATA_HTML_URI_PATTERN = Pattern.compile("(?i)data\\s*:\\s*text/html");
    private static final Pattern HIDDEN_CSS_PATTERN = Pattern.compile(
            "(?i)(font-size\\s*:\\s*0(?:px|pt|em|rem|%)?|display\\s*:\\s*none|opacity\\s*:\\s*0(?:\\.0+)?\\b|visibility\\s*:\\s*hidden)"
    );

    private static final Set<String> DANGEROUS_EXTENSIONS = Set.of(
            ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".ps1",
            ".hta", ".iso", ".img", ".lnk", ".msi", ".dll", ".docm", ".xlsm", ".pptm",
            ".html", ".htm", ".svg", ".zip", ".rar", ".7z", ".mobileconfig"
    );

    private static final Set<String> ZIP_LIKE_EXTENSIONS = Set.of(
            ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".jar", ".apk"
    );

    private final ArchiveSafetyGuard archiveSafetyGuard;

    public BodyAndAttachmentParserService(ArchiveSafetyGuard archiveSafetyGuard) {
        this.archiveSafetyGuard = archiveSafetyGuard;
    }

    public record BodyAnalysis(
            List<ExtractedLink> links,
            List<TrackingPixel> trackingPixels,
            List<QrCodeFinding> qrCodeFindings,
            List<AttachmentInfo> attachments,
            MimeNode mimeTree,
            boolean multipartMismatch,
            Double multipartSimilarity,
            List<HtmlObfuscationFinding> htmlFindings,
            String htmlBodyPreview,
            String plainTextBody,
            String htmlVisibleText,
            List<String> imageAltTexts,
            List<String> imageFilenames
    ) {
        public BodyAnalysis(
                List<ExtractedLink> links,
                List<TrackingPixel> trackingPixels,
                List<QrCodeFinding> qrCodeFindings,
                List<AttachmentInfo> attachments,
                MimeNode mimeTree,
                boolean multipartMismatch,
                Double multipartSimilarity,
                List<HtmlObfuscationFinding> htmlFindings,
                String htmlBodyPreview
        ) {
            this(links, trackingPixels, qrCodeFindings, attachments, mimeTree,
                    multipartMismatch, multipartSimilarity, htmlFindings, htmlBodyPreview,
                    "", "", List.of(), List.of());
        }
    }

    public BodyAnalysis parse(List<HeaderEntry> topHeaders, String rawBody) {
        String contentType = EmailHeaderUtils.findFirstHeader(topHeaders, "Content-Type");
        String transferEncoding = EmailHeaderUtils.findFirstHeader(topHeaders, "Content-Transfer-Encoding");
        String disposition = EmailHeaderUtils.findFirstHeader(topHeaders, "Content-Disposition");
        String contentId = EmailHeaderUtils.findFirstHeader(topHeaders, "Content-ID");

        Map<String, ExtractedLink> uniqueLinks = new LinkedHashMap<>();
        List<TrackingPixel> trackingPixels = new ArrayList<>();
        List<QrCodeFinding> qrFindings = new ArrayList<>();
        List<AttachmentInfo> attachments = new ArrayList<>();
        List<HtmlObfuscationFinding> htmlFindings = new ArrayList<>();
        StringBuilder plainAccumulator = new StringBuilder();
        StringBuilder htmlTextAccumulator = new StringBuilder();
        StringBuilder rawHtmlPreview = new StringBuilder();

        ParseBudget budget = new ParseBudget();
        MimeNode mimeTree = processPart(
                "1", contentType, "text/plain", transferEncoding, disposition, contentId,
                rawBody != null ? rawBody : "",
                uniqueLinks, trackingPixels, qrFindings, attachments, htmlFindings,
                plainAccumulator, htmlTextAccumulator, rawHtmlPreview, 0, budget
        );

        Double similarity = null;
        boolean multipartMismatch = false;
        String plainStr = plainAccumulator.toString().trim();
        String htmlStr = htmlTextAccumulator.toString().trim();
        if (plainStr.length() >= 25 && htmlStr.length() >= 25) {
            similarity = computeTokenSimilarity(plainStr, htmlStr);
            if (similarity < 0.25) multipartMismatch = true;
        }

        // Sanitize untrusted HTML AFTER forensic link/pixel/obfuscation extraction so preview is inert
        String previewHtml = rawHtmlPreview.length() > 0
                ? HtmlPreviewSanitizer.sanitizeForPreview(rawHtmlPreview.toString())
                : null;
        return new BodyAnalysis(
                new ArrayList<>(uniqueLinks.values()), trackingPixels, qrFindings, attachments,
                mimeTree, multipartMismatch, similarity, htmlFindings, previewHtml,
                plainStr, htmlStr,
                List.copyOf(budget.imageAltTexts),
                List.copyOf(budget.imageFilenames)
        );
    }

    private static final class ParseBudget {
        int totalParts = 0;
        boolean limitNoted = false;
        final Set<String> seenAttachmentNames = new HashSet<>();
        final Set<String> recordedMimeAnomalyCodes = new HashSet<>();
        final Set<String> imageAltTexts = new LinkedHashSet<>();
        final Set<String> imageFilenames = new LinkedHashSet<>();
    }

    private static boolean hasDangerousExtension(String filename) {
        if (filename == null || filename.isBlank()) return false;
        String lower = filename.replaceAll("[\u202E\u202D\u200F\u200E]", "").trim().toLowerCase(Locale.ROOT);
        for (String ext : DANGEROUS_EXTENSIONS) {
            if (lower.endsWith(ext)) return true;
        }
        return false;
    }

    /**
     * Extracts inert image metadata (decoded alt text and image basenames from src paths) for brand-impersonation
     * analysis. Never fetches remote resources; values are only string-inspected.
     */
    private static void extractImageMetadata(String html, ParseBudget budget) {
        if (html == null || html.isEmpty()) return;
        Matcher m = IMG_TAG_PATTERN.matcher(html);
        int scanned = 0;
        while (m.find() && scanned++ < 256) {
            String attrs = m.group(1);
            String alt = extractAttr(ALT_ATTR_PATTERN, attrs);
            if (alt != null && !alt.isBlank() && budget.imageAltTexts.size() < 64) {
                String decoded = UrlForensicsUtils.decodeHtmlEntities(alt).replaceAll("\\s+", " ").trim();
                if (!decoded.isEmpty()) budget.imageAltTexts.add(truncate(decoded, 300));
            }
            String src = extractAttr(SRC_ATTR_PATTERN, attrs);
            if (src != null && !src.isBlank() && budget.imageFilenames.size() < 64) {
                String s = UrlForensicsUtils.decodeHtmlEntities(src).trim();
                if (s.toLowerCase(Locale.ROOT).startsWith("data:")) continue;
                if (s.toLowerCase(Locale.ROOT).startsWith("cid:")) s = s.substring(4);
                int cut = s.length();
                for (char c : new char[]{'?', '#'}) {
                    int idx = s.indexOf(c);
                    if (idx >= 0 && idx < cut) cut = idx;
                }
                s = s.substring(0, cut);
                int slash = Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\'));
                String base = slash >= 0 ? s.substring(slash + 1) : s;
                if (!base.isBlank() && base.contains(".")) {
                    budget.imageFilenames.add(truncate(FilenameSanitizer.sanitizeDisplayFilename(base, base), 200));
                }
            }
        }
    }

    private void recordMimeLimitFinding(List<HtmlObfuscationFinding> htmlFindings, ParseBudget budget, String detail) {
        if (!budget.limitNoted) {
            budget.limitNoted = true;
            log.warn("MIME structural safety limit reached: {}", detail);
            htmlFindings.add(new HtmlObfuscationFinding(
                    "MIME-LIMIT-EXCEEDED",
                    "HIGH",
                    "MIME Structural Safety Limit Reached",
                    detail,
                    "[MIME structure truncated at safety boundary]"
            ));
        }
    }

    private void recordMimeAnomalyOnce(
            List<HtmlObfuscationFinding> htmlFindings,
            ParseBudget budget,
            String code,
            String severity,
            String title,
            String detail,
            String snippet
    ) {
        if (budget.recordedMimeAnomalyCodes.add(code)) {
            htmlFindings.add(new HtmlObfuscationFinding(code, severity, title, detail, snippet != null ? snippet : ""));
        }
    }

    private MimeNode processPart(
            String partId,
            String contentType,
            String defaultMimeType,
            String transferEncoding,
            String disposition,
            String contentId,
            String body,
            Map<String, ExtractedLink> links,
            List<TrackingPixel> trackingPixels,
            List<QrCodeFinding> qrFindings,
            List<AttachmentInfo> attachments,
            List<HtmlObfuscationFinding> htmlFindings,
            StringBuilder plainAccumulator,
            StringBuilder htmlTextAccumulator,
            StringBuilder rawHtmlPreview,
            int depth,
            ParseBudget budget
    ) {
        MimeTypeResolution mimeRes = resolveMimeType(contentType, defaultMimeType);
        String mime = mimeRes.mimeType();
        if (mimeRes.invalidDeclaration()) {
            recordMimeAnomalyOnce(
                    htmlFindings, budget,
                    "MIME-INVALID-CONTENT-TYPE", "LOW",
                    "Invalid or Malformed Content-Type Declaration",
                    "Part [" + partId + "] declares malformed Content-Type '" + truncate(String.valueOf(contentType), 80)
                            + "'; normalized safely to '" + mime + "' per RFC 2045.",
                    truncate("Content-Type: " + contentType, 120)
            );
        }

        String rawFilename = MimeParameterDecoder.extractFilename(disposition, contentType);
        String safeFilename = rawFilename != null ? FilenameSanitizer.sanitizeDisplayFilename(rawFilename, null) : null;
        String dispClean = disposition != null ? disposition.split(";")[0].trim().toLowerCase(Locale.ROOT) : "inline";

        if (depth > MAX_MIME_DEPTH) {
            recordMimeLimitFinding(htmlFindings, budget,
                    "MIME nesting exceeded maximum depth (" + MAX_MIME_DEPTH + "); deeper nested parts skipped.");
            return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, 0, List.of());
        }
        budget.totalParts++;
        if (budget.totalParts > MAX_TOTAL_MIME_PARTS) {
            recordMimeLimitFinding(htmlFindings, budget,
                    "MIME entity exceeded maximum total parts (" + MAX_TOTAL_MIME_PARTS + "); excess parts skipped.");
            return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, 0, List.of());
        }

        // --- A. MULTIPART CONTAINER (RFC 2046 §5.1) ---
        if (mime.startsWith("multipart/")) {
            String boundary = MimeParameterDecoder.extractNamedParameter(contentType, "boundary");
            List<MimeNode> children = new ArrayList<>();
            if (boundary == null || boundary.isBlank()) {
                recordMimeAnomalyOnce(
                        htmlFindings, budget,
                        "MIME-MALFORMED-BOUNDARY", "MEDIUM",
                        "Missing Multipart Boundary Parameter",
                        "Multipart entity [" + partId + "] (" + mime + ") omits the mandatory RFC 2046 boundary= parameter; inspecting raw body directly.",
                        truncate("Content-Type: " + contentType, 120)
                );
                inspectFallbackUnstructuredBody(body, links, trackingPixels, htmlFindings, plainAccumulator, htmlTextAccumulator, rawHtmlPreview, budget);
                return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding,
                        body != null ? body.length() : 0, List.of());
            }

            if (body == null || body.isEmpty()) {
                return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, 0, List.of());
            }

            MultipartSplitResult splitResult = splitMultipartByBoundary(body, boundary);
            if (!splitResult.foundOpeningBoundary()) {
                recordMimeAnomalyOnce(
                        htmlFindings, budget,
                        "MIME-MALFORMED-BOUNDARY", "MEDIUM",
                        "Declared Multipart Boundary Absent in Body",
                        "Multipart entity [" + partId + "] declared boundary='" + truncate(boundary, 60)
                                + "', but no matching '--boundary' delimiter line appeared in the body; inspecting raw body directly.",
                        truncate("boundary=" + boundary, 120)
                );
                inspectFallbackUnstructuredBody(body, links, trackingPixels, htmlFindings, plainAccumulator, htmlTextAccumulator, rawHtmlPreview, budget);
                return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, body.length(), List.of());
            }

            if (!splitResult.foundClosingBoundary()) {
                recordMimeAnomalyOnce(
                        htmlFindings, budget,
                        "MIME-UNCLOSED-BOUNDARY", "LOW",
                        "Unclosed Multipart Boundary (Missing Closing '--boundary--')",
                        "Multipart entity [" + partId + "] is missing its closing '--" + truncate(boundary, 50)
                                + "--' terminator (truncated or malformed MIME structure per RFC 2046 §5.1.1).",
                        truncate("--" + boundary + "-- [missing]", 120)
                );
            }

            if (splitResult.truncatedAtLimit()) {
                recordMimeLimitFinding(htmlFindings, budget,
                        "Multipart section exceeded per-container part limit (" + MAX_PARTS_PER_MULTIPART + ").");
            }

            // RFC 2046 §5.1.5: default child Content-Type inside multipart/digest is message/rfc822; otherwise text/plain
            String childDefaultMime = "multipart/digest".equals(mime) ? "message/rfc822" : "text/plain";
            int childIdx = 1;
            for (String section : splitResult.parts()) {
                if (childIdx > MAX_PARTS_PER_MULTIPART || budget.totalParts >= MAX_TOTAL_MIME_PARTS) {
                    recordMimeLimitFinding(htmlFindings, budget,
                            "Multipart section exceeded per-container part limit (" + MAX_PARTS_PER_MULTIPART + ").");
                    break;
                }
                EmailHeaderUtils.SplitEml partSplit = EmailHeaderUtils.splitAndExtract(section);
                children.add(processPart(
                        partId + "." + childIdx++,
                        EmailHeaderUtils.findFirstHeader(partSplit.headers(), "Content-Type"),
                        childDefaultMime,
                        EmailHeaderUtils.findFirstHeader(partSplit.headers(), "Content-Transfer-Encoding"),
                        EmailHeaderUtils.findFirstHeader(partSplit.headers(), "Content-Disposition"),
                        EmailHeaderUtils.findFirstHeader(partSplit.headers(), "Content-ID"),
                        partSplit.rawBody(),
                        links, trackingPixels, qrFindings, attachments, htmlFindings,
                        plainAccumulator, htmlTextAccumulator, rawHtmlPreview, depth + 1, budget
                ));
            }
            return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, body.length(), children);
        }

        // --- B. ENCAPSULATED RFC 822 / RFC 5322 MESSAGE PART (message/rfc822) ---
        CharsetResolution charsetRes = MimeParameterDecoder.resolveCharset(contentType);
        if ("message/rfc822".equals(mime) && body != null && !body.isBlank()) {
            DecodedPayload encapDecoded = decodeBodyWithDiagnostics(body, transferEncoding, charsetRes);
            String encapText = MimeParameterDecoder.decodePartBytesToText(encapDecoded.bytes(), charsetRes);
            EmailHeaderUtils.SplitEml innerMsg = EmailHeaderUtils.splitAndExtract(encapText);
            List<MimeNode> innerChildren = new ArrayList<>();
            if (!innerMsg.headers().isEmpty() || !innerMsg.rawBody().isBlank()) {
                innerChildren.add(processPart(
                        partId + ".1",
                        EmailHeaderUtils.findFirstHeader(innerMsg.headers(), "Content-Type"),
                        "text/plain",
                        EmailHeaderUtils.findFirstHeader(innerMsg.headers(), "Content-Transfer-Encoding"),
                        EmailHeaderUtils.findFirstHeader(innerMsg.headers(), "Content-Disposition"),
                        EmailHeaderUtils.findFirstHeader(innerMsg.headers(), "Content-ID"),
                        innerMsg.rawBody(),
                        links, trackingPixels, qrFindings, attachments, htmlFindings,
                        plainAccumulator, htmlTextAccumulator, rawHtmlPreview, depth + 1, budget
                ));
            }
            return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding,
                    encapDecoded.bytes().length, innerChildren);
        }

        // --- C. LEAF BODY OR ATTACHMENT PART ---
        boolean isAttachment = (disposition != null && disposition.toLowerCase(Locale.ROOT).contains("attachment"))
                || (rawFilename != null && !mime.equals("text/plain") && !mime.equals("text/html"))
                || (rawFilename != null && disposition != null && disposition.toLowerCase(Locale.ROOT).contains("filename"))
                // Never rely exclusively on Content-Type/Disposition: a named part carrying a high-risk extension
                // (e.g. Profile.MobileConfig declared as text/plain inline) is always captured as an attachment.
                || hasDangerousExtension(rawFilename);

        if ((body == null || body.isBlank()) && !isAttachment) {
            return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, 0, List.of());
        }

        DecodedPayload decodedPayload = (body == null || body.isEmpty())
                ? new DecodedPayload(new byte[0], false, null)
                : decodeBodyWithDiagnostics(body, transferEncoding, charsetRes);
        byte[] decodedBytes = decodedPayload.bytes();

        if (decodedPayload.malformed()) {
            recordMimeAnomalyOnce(
                    htmlFindings, budget,
                    "MIME-MALFORMED-ENCODING", "LOW",
                    "Malformed or Truncated MIME Transfer Encoding",
                    "Part [" + partId + "] (" + mime + ") exhibited malformed or truncated "
                            + (transferEncoding != null ? transferEncoding : "transfer") + " data: " + decodedPayload.diagnostic(),
                    truncate("Part " + partId + " CTE=" + transferEncoding, 120)
            );
        }

        if (isAttachment) {
            if (attachments.size() >= MAX_ATTACHMENTS) {
                recordMimeLimitFinding(htmlFindings, budget,
                        "Attachment count exceeded safety limit (" + MAX_ATTACHMENTS + "); excess attachments skipped.");
            } else {
                String rawEffectiveName = rawFilename != null ? rawFilename : "unnamed-" + partId + ".bin";
                String safeDisplay = FilenameSanitizer.sanitizeDisplayFilename(rawEffectiveName, "unnamed-" + partId + ".bin");
                boolean duplicateName = !budget.seenAttachmentNames.add(safeDisplay.toLowerCase(Locale.ROOT));
                String sha256 = EmailHeaderUtils.sha256Hex(decodedBytes);
                AttachmentInspection insp = inspectAttachmentFull(
                        rawEffectiveName, mime, decodedBytes, duplicateName, decodedPayload.malformed(), decodedPayload.diagnostic());
                attachments.add(new AttachmentInfo(
                        safeDisplay, mime, decodedBytes.length, sha256,
                        insp.suspicious(), insp.rtlo(), insp.doubleExt(), insp.encryptedZip(), insp.zipBomb(),
                        insp.note(), null, null,
                        rawEffectiveName,
                        insp.detectedMime(),
                        insp.mimeMismatch(),
                        duplicateName,
                        decodedBytes.length == 0,
                        insp.malformedEncoding()
                ));
            }
        }

        if (decodedBytes.length == 0) {
            return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, 0, List.of());
        }

        if (mime.startsWith("image/") || (safeFilename != null && safeFilename.toLowerCase(Locale.ROOT).matches(".*\\.(png|jpg|jpeg|gif|bmp|webp)$"))) {
            if (safeFilename != null && budget.imageFilenames.size() < 64) {
                budget.imageFilenames.add(truncate(safeFilename, 200));
            }
            String imgLabel = safeFilename != null ? safeFilename : (contentId != null ? "cid:" + cleanCid(contentId) : "inline-image-" + partId);
            scanImageForQr(imgLabel, decodedBytes, qrFindings, links);
        }

        if (!charsetRes.supported()) {
            recordMimeAnomalyOnce(
                    htmlFindings, budget,
                    "MIME-UNSUPPORTED-CHARSET", "LOW",
                    "Unsupported or Unrecognized MIME Charset",
                    "Part [" + partId + "] declared unrecognized charset='" + truncate(charsetRes.declaredCharset(), 48)
                            + "'; decoded via lossless UTF-8 / ISO-8859-1 fallback.",
                    truncate("charset=" + charsetRes.declaredCharset(), 120)
            );
        }

        if ("text/html".equals(mime) || (isAttachment && "text/html".equals(detectMagicMimeType(decodedBytes)))) {
            String htmlText = MimeParameterDecoder.decodePartBytesToText(decodedBytes, charsetRes);
            String inspectHtml = htmlText.length() > MAX_HTML_INSPECT_CHARS
                    ? htmlText.substring(0, MAX_HTML_INSPECT_CHARS)
                    : htmlText;
            if (!isAttachment && rawHtmlPreview.length() == 0) rawHtmlPreview.append(inspectHtml);
            if (!isAttachment) {
                String visible = UrlForensicsUtils.decodeHtmlEntities(HTML_TAG_STRIP.matcher(inspectHtml).replaceAll(" "))
                        .replaceAll("\\s+", " ").trim();
                htmlTextAccumulator.append(' ').append(visible);
            }
            extractHtmlLinks(inspectHtml, links, isAttachment ? "attachment:" + safeFilename : "text/html");
            if (!isAttachment) {
                extractImageMetadata(inspectHtml, budget);
            }
            detectTrackingPixels(inspectHtml, trackingPixels);
            detectHtmlObfuscation(inspectHtml, htmlFindings);
        } else if ("text/plain".equals(mime) || mime.startsWith("text/")) {
            String plainText = MimeParameterDecoder.decodePartBytesToText(decodedBytes, charsetRes);
            String inspectPlain = plainText.length() > MAX_HTML_INSPECT_CHARS
                    ? plainText.substring(0, MAX_HTML_INSPECT_CHARS)
                    : plainText;
            if (!isAttachment) {
                plainAccumulator.append(' ').append(inspectPlain);
            }
            extractPlainLinks(inspectPlain, links, isAttachment ? "attachment:" + safeFilename : mime);
        }

        return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, decodedBytes.length, List.of());
    }

    private void inspectFallbackUnstructuredBody(
            String body,
            Map<String, ExtractedLink> links,
            List<TrackingPixel> trackingPixels,
            List<HtmlObfuscationFinding> htmlFindings,
            StringBuilder plainAccumulator,
            StringBuilder htmlTextAccumulator,
            StringBuilder rawHtmlPreview,
            ParseBudget budget
    ) {
        if (body == null || body.isBlank()) return;
        String slice = body.length() > MAX_HTML_INSPECT_CHARS ? body.substring(0, MAX_HTML_INSPECT_CHARS) : body;
        String lower = slice.toLowerCase(Locale.ROOT);
        if (lower.contains("<html") || lower.contains("<a ") || lower.contains("<form") || lower.contains("href=")) {
            if (rawHtmlPreview.length() == 0) rawHtmlPreview.append(slice);
            if (budget != null) extractImageMetadata(slice, budget);
            String visible = UrlForensicsUtils.decodeHtmlEntities(HTML_TAG_STRIP.matcher(slice).replaceAll(" "))
                    .replaceAll("\\s+", " ").trim();
            htmlTextAccumulator.append(' ').append(visible);
            extractHtmlLinks(slice, links, "malformed-multipart-fallback");
            detectTrackingPixels(slice, trackingPixels);
            detectHtmlObfuscation(slice, htmlFindings);
        } else {
            plainAccumulator.append(' ').append(slice);
            extractPlainLinks(slice, links, "malformed-multipart-fallback");
        }
    }

    private record MultipartSplitResult(
            List<String> parts,
            boolean foundOpeningBoundary,
            boolean foundClosingBoundary,
            boolean truncatedAtLimit
    ) {}

    /**
     * Line-anchored RFC 2046 §5.1.1 multipart boundary splitter.
     * Prevents prefix collisions when a nested boundary begins with the outer boundary string,
     * ignores preamble and epilogue sections, allows optional transport padding WSP on delimiter lines,
     * and detects missing closing {@code --boundary--} delimiters.
     */
    private static MultipartSplitResult splitMultipartByBoundary(String body, String boundary) {
        Pattern boundaryLinePattern = Pattern.compile(
                "(?m)^--" + Pattern.quote(boundary) + "(--)?[ \\t]*\\r?$"
        );
        Matcher m = boundaryLinePattern.matcher(body);
        List<BoundaryHit> hits = new ArrayList<>();
        while (m.find()) {
            boolean closing = "--".equals(m.group(1));
            int lineStart = m.start();
            int afterLine = m.end();
            if (afterLine < body.length() && body.charAt(afterLine) == '\r') afterLine++;
            if (afterLine < body.length() && body.charAt(afterLine) == '\n') afterLine++;
            hits.add(new BoundaryHit(lineStart, afterLine, closing));
            if (closing || hits.size() > MAX_PARTS_PER_MULTIPART + 2) {
                break;
            }
        }

        if (hits.isEmpty()) {
            return new MultipartSplitResult(List.of(), false, false, false);
        }

        List<String> parts = new ArrayList<>();
        boolean sawClosing = false;
        boolean truncated = false;

        for (int i = 0; i < hits.size(); i++) {
            BoundaryHit cur = hits.get(i);
            if (cur.closing) {
                sawClosing = true;
                break;
            }
            if (parts.size() >= MAX_PARTS_PER_MULTIPART) {
                truncated = true;
                break;
            }
            int partStart = cur.afterLineEnd;
            int partEnd;
            if (i + 1 < hits.size()) {
                partEnd = stripPrecedingSingleLineBreak(body, hits.get(i + 1).lineStart);
            } else {
                partEnd = body.length();
            }
            if (partEnd >= partStart) {
                String section = body.substring(partStart, partEnd);
                if (!section.isEmpty()) {
                    parts.add(section);
                }
            }
        }
        return new MultipartSplitResult(parts, true, sawClosing, truncated);
    }

    private record BoundaryHit(int lineStart, int afterLineEnd, boolean closing) {}

    private static int stripPrecedingSingleLineBreak(String s, int boundaryLineStart) {
        int end = boundaryLineStart;
        // RFC 2046 §5.1.1: the CRLF preceding the boundary delimiter line belongs to the boundary, not the body part
        if (end > 0 && s.charAt(end - 1) == '\n') {
            end--;
            if (end > 0 && s.charAt(end - 1) == '\r') {
                end--;
            }
        } else if (end > 0 && s.charAt(end - 1) == '\r') {
            end--;
        }
        return end;
    }

    private void scanImageForQr(String sourceName, byte[] imageBytes, List<QrCodeFinding> qrFindings, Map<String, ExtractedLink> links) {
        if (imageBytes == null || imageBytes.length < 16 || imageBytes.length > MAX_QR_IMAGE_BYTES) return;
        try {
            BufferedImage image = decodeImageBounded(sourceName, imageBytes);
            if (image == null) return;
            LuminanceSource source = new BufferedImageLuminanceSource(image);
            Result decoded = new MultiFormatReader().decode(new BinaryBitmap(new HybridBinarizer(source)));
            if (decoded != null && decoded.getText() != null && !decoded.getText().isBlank()) {
                String payload = decoded.getText().trim();
                ParsedUrlInfo parsedUrl = UrlForensicsUtils.inspectUrlCandidate(payload, false);
                boolean isUrl = parsedUrl != null;
                String defanged = isUrl ? parsedUrl.defangedUrl() : payload;
                String host = isUrl ? parsedUrl.targetAsciiHost() : null;
                qrFindings.add(new QrCodeFinding(sourceName, payload, defanged, isUrl, host));

                if (isUrl) {
                    links.putIfAbsent("qr|" + defanged, new ExtractedLink(
                            payload,
                            defanged,
                            "[QR_CODE_PAYLOAD in " + sourceName + "]",
                            host,
                            null,
                            false,
                            parsedUrl.punycodeOrIdn(),
                            parsedUrl.decodedUnicodeHost(),
                            "qr:" + sourceName,
                            buildUrlForensicNote("URL decoded from embedded QR code (Quishing indicator)", parsedUrl, false, null),
                            null,
                            parsedUrl.normalizedUrl(),
                            null,
                            parsedUrl.embeddedCredentials(),
                            parsedUrl.entityDecoded(),
                            parsedUrl.percentEncoded(),
                            parsedUrl.defangedInSource()
                    ));
                }
            }
        } catch (NotFoundException expectedNoQr) {
            // Normal path when an inline/attached image does not contain a QR code
        } catch (Exception e) {
            log.debug("QR code inspection skipped for {}: {}", sourceName, e.toString());
        }
    }

    private BufferedImage decodeImageBounded(String sourceName, byte[] imageBytes) throws Exception {
        try (ImageInputStream iis = ImageIO.createImageInputStream(new ByteArrayInputStream(imageBytes))) {
            if (iis == null) return null;
            Iterator<ImageReader> readers = ImageIO.getImageReaders(iis);
            if (!readers.hasNext()) return null;
            ImageReader reader = readers.next();
            try {
                reader.setInput(iis, true, true);
                int width = reader.getWidth(0);
                int height = reader.getHeight(0);
                if (width <= 0 || height <= 0
                        || width > MAX_QR_IMAGE_DIMENSION
                        || height > MAX_QR_IMAGE_DIMENSION
                        || (long) width * (long) height > MAX_QR_IMAGE_PIXELS) {
                    log.warn("Rejected oversized image dimensions ({}x{}) during QR inspection of {}", width, height, sourceName);
                    return null;
                }
                return reader.read(0);
            } finally {
                reader.dispose();
            }
        }
    }

    private void detectTrackingPixels(String html, List<TrackingPixel> pixels) {
        Matcher imgMatcher = IMG_TAG_PATTERN.matcher(html);
        Set<String> seen = new HashSet<>();
        while (imgMatcher.find()) {
            String attrs = imgMatcher.group(1);
            String rawSrc = extractAttr(SRC_ATTR_PATTERN, attrs);
            if (rawSrc == null || rawSrc.isBlank()) continue;
            String src = UrlForensicsUtils.decodeHtmlEntities(rawSrc).trim();
            if (src.toLowerCase(Locale.ROOT).startsWith("cid:")) continue;
            ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(src, false);
            if (parsed == null) continue;

            Integer w = extractIntAttr(WIDTH_ATTR_PATTERN, attrs);
            Integer h = extractIntAttr(HEIGHT_ATTR_PATTERN, attrs);
            String style = extractAttr(STYLE_ATTR_PATTERN, attrs);
            String styleLower = style != null ? style.toLowerCase(Locale.ROOT) : "";

            List<String> reasons = new ArrayList<>();
            if ((w != null && w <= 1) || (h != null && h <= 1)) reasons.add("dimensions=" + (w != null ? w : "?") + "x" + (h != null ? h : "?"));
            if (styleLower.contains("display:none") || styleLower.contains("display: none")) reasons.add("display:none");
            if (styleLower.contains("visibility:hidden") || styleLower.contains("visibility: hidden")) reasons.add("visibility:hidden");
            if (styleLower.matches(".*opacity\\s*:\\s*0(?:\\.0+)?\\b.*")) reasons.add("opacity:0");
            if (styleLower.matches(".*width\\s*:\\s*[01]px.*") || styleLower.matches(".*height\\s*:\\s*[01]px.*")) reasons.add("css-1px");

            if (!reasons.isEmpty()) {
                String defanged = parsed.defangedUrl();
                if (seen.add(defanged)) {
                    String snippet = imgMatcher.group(0);
                    if (snippet.length() > 140) snippet = snippet.substring(0, 140) + "...";
                    pixels.add(new TrackingPixel(defanged, parsed.targetAsciiHost(), String.join(", ", reasons), snippet));
                }
            }
        }
    }

    private void detectHtmlObfuscation(String html, List<HtmlObfuscationFinding> findings) {
        Set<String> added = new HashSet<>();
        findings.forEach(f -> added.add(f.code()));

        Matcher formM = FORM_PATTERN.matcher(html);
        if (formM.find() && added.add("HTML-FORM")) {
            findings.add(new HtmlObfuscationFinding("HTML-FORM", "HIGH", "Embedded HTML <form> Element",
                    "HTML body contains an interactive form submission element, frequently used for direct credential harvesting.", truncate(formM.group(0), 120)));
        }
        Matcher pwdM = PASSWORD_INPUT_PATTERN.matcher(html);
        if (pwdM.find() && added.add("HTML-PASSWORD")) {
            findings.add(new HtmlObfuscationFinding("HTML-PASSWORD", "CRITICAL", "Credential Harvesting <input type=\"password\">",
                    "Password input control detected inside email HTML body.", truncate(pwdM.group(0), 120)));
        }
        Matcher scriptM = SCRIPT_TAG_PATTERN.matcher(html);
        if (scriptM.find() && added.add("HTML-SCRIPT")) {
            findings.add(new HtmlObfuscationFinding("HTML-SCRIPT", "HIGH", "Embedded <script> Tag",
                    "Script element embedded inside email HTML content.", truncate(scriptM.group(0), 120)));
        }
        Matcher dataUriM = DATA_HTML_URI_PATTERN.matcher(html);
        if (dataUriM.find() && added.add("HTML-DATA-URI")) {
            findings.add(new HtmlObfuscationFinding("HTML-DATA-URI", "HIGH", "data:text/html URI Smuggling",
                    "Inline data:text/html URI detected (HTML smuggling evasion technique).", dataUriM.group(0)));
        }
        Matcher hiddenCssM = HIDDEN_CSS_PATTERN.matcher(html);
        if (hiddenCssM.find() && added.add("HTML-HIDDEN-TEXT")) {
            findings.add(new HtmlObfuscationFinding("HTML-HIDDEN-TEXT", "MEDIUM", "Hidden Text / CSS Obfuscation",
                    "CSS hiding properties (font-size:0 / display:none / opacity:0) detected in HTML body.", hiddenCssM.group(0)));
        }
    }

    public record AttachmentInspection(
            boolean suspicious,
            boolean rtlo,
            boolean doubleExt,
            boolean encryptedZip,
            boolean zipBomb,
            String note,
            String detectedMime,
            boolean mimeMismatch,
            boolean malformedEncoding
    ) {
        public AttachmentInspection(boolean suspicious, boolean rtlo, boolean doubleExt, boolean encryptedZip, boolean zipBomb, String note) {
            this(suspicious, rtlo, doubleExt, encryptedZip, zipBomb, note, null, false, false);
        }
    }

    public AttachmentInspection inspectAttachment(String filename, String mime, byte[] bytes) {
        return inspectAttachmentFull(filename, mime, bytes, false, false, null);
    }

    private AttachmentInspection inspectAttachmentFull(
            String filename,
            String mime,
            byte[] bytes,
            boolean duplicateFilename,
            boolean encodingMalformed,
            String encodingDiagnostic
    ) {
        List<String> notes = new ArrayList<>();
        boolean rtlo = filename.indexOf('\u202E') >= 0 || filename.indexOf('\u202D') >= 0 || filename.indexOf('\u200F') >= 0;
        if (rtlo) notes.add("RTLO_FILENAME: Unicode Right-to-Left Override character (U+202E) detected in filename");

        String stripped = filename.replaceAll("[\u202E\u202D\u200F\u200E]", "");
        String lower = stripped.toLowerCase(Locale.ROOT);
        boolean doubleExt = lower.matches(".*\\.(pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|txt|csv)\\.(html?|exe|js|jse|vbs|vbe|scr|bat|cmd|ps1|zip|rar|7z|lnk|iso|img|hta|msi|dll)$");
        if (doubleExt) notes.add("Double file extension masquerading technique");

        boolean dangerousExt = false;
        for (String ext : DANGEROUS_EXTENSIONS) {
            if (lower.endsWith(ext)) {
                dangerousExt = true;
                notes.add("High-risk file extension (" + ext + ")");
                break;
            }
        }

        if (duplicateFilename) {
            notes.add("DUPLICATE_FILENAME: multiple MIME attachments share filename '" + stripped + "'");
        }
        if (bytes.length == 0) {
            notes.add("EMPTY_ATTACHMENT: 0-byte attachment payload");
        }

        boolean malformedFlag = encodingMalformed;
        if (encodingMalformed) {
            notes.add("MALFORMED_ENCODING: " + (encodingDiagnostic != null ? encodingDiagnostic : "corrupt/truncated MIME encoding"));
        }

        String detectedMime = detectMagicMimeType(bytes);
        boolean mimeMismatch = isSuspiciousMagicMismatch(lower, mime, detectedMime);
        if (mimeMismatch) {
            notes.add("CONTENT_TYPE_MISMATCH: declared '" + mime + "' (" + stripped + ") but payload magic bytes match '" + detectedMime + "'");
        }

        boolean encryptedZip = false;
        boolean zipBomb = false;
        boolean isZipMagic = "application/zip".equals(detectedMime);
        boolean isZipExt = ZIP_LIKE_EXTENSIONS.stream().anyMatch(lower::endsWith);
        if (bytes.length > 0 && (isZipMagic || isZipExt || (mime != null && (mime.contains("zip") || mime.contains("officedocument"))))) {
            ArchiveSafetyGuard.ArchiveInspectionResult scan = archiveSafetyGuard.inspectZipSafely(bytes);
            encryptedZip = scan.encrypted();
            zipBomb = scan.zipBomb();
            if (encryptedZip) notes.add("ENCRYPTED_ZIP: password-protected archive evades automated inspection");
            if (zipBomb) notes.add("ZIP_BOMB_DETECTED: " + (scan.reason() != null ? scan.reason() : "archive safety limit exceeded"));
            if (scan.malformed()) {
                malformedFlag = true;
                notes.add("Malformed ZIP structure (" + scan.reason() + ")");
            }
        }

        if (mime != null && (mime.contains("javascript") || mime.contains("x-msdownload") || mime.contains("x-dosexec") || mime.contains("text/html"))) {
            if (!dangerousExt) notes.add("High-risk MIME type (" + mime + ")");
            dangerousExt = true;
        }
        if ("application/x-dosexec".equals(detectedMime) || "application/x-elf".equals(detectedMime) || "application/x-ms-shortcut".equals(detectedMime)) {
            dangerousExt = true;
        }

        boolean suspicious = rtlo || doubleExt || dangerousExt || encryptedZip || zipBomb || mimeMismatch || duplicateFilename;
        return new AttachmentInspection(
                suspicious, rtlo, doubleExt, encryptedZip, zipBomb,
                notes.isEmpty() ? "Attachment decoded (no static anomalies observed)" : String.join("; ", notes),
                detectedMime, mimeMismatch, malformedFlag
        );
    }

    public static String detectMagicMimeType(byte[] bytes) {
        if (bytes == null || bytes.length < 2) return null;
        // Windows PE / DOS MZ executable
        if (bytes[0] == 0x4D && bytes[1] == 0x5A) return "application/x-dosexec";
        if (bytes.length >= 4) {
            // ELF binary
            if (bytes[0] == 0x7F && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F') return "application/x-elf";
            // PDF document
            if (bytes[0] == '%' && bytes[1] == 'P' && bytes[2] == 'D' && bytes[3] == 'F') return "application/pdf";
            // ZIP / OOXML / JAR container
            if (bytes[0] == 0x50 && bytes[1] == 0x4B && (bytes[2] == 0x03 || bytes[2] == 0x05 || bytes[2] == 0x07)) return "application/zip";
            // PNG
            if ((bytes[0] & 0xFF) == 0x89 && bytes[1] == 'P' && bytes[2] == 'N' && bytes[3] == 'G') return "image/png";
            // GIF
            if (bytes[0] == 'G' && bytes[1] == 'I' && bytes[2] == 'F' && bytes[3] == '8') return "image/gif";
            // RAR
            if (bytes[0] == 'R' && bytes[1] == 'a' && bytes[2] == 'r' && bytes[3] == '!') return "application/x-rar-compressed";
        }
        if (bytes.length >= 3 && (bytes[0] & 0xFF) == 0xFF && (bytes[1] & 0xFF) == 0xD8 && (bytes[2] & 0xFF) == 0xFF) {
            return "image/jpeg";
        }
        if (bytes.length >= 6 && bytes[0] == '7' && bytes[1] == 'z'
                && (bytes[2] & 0xFF) == 0xBC && (bytes[3] & 0xFF) == 0xAF
                && (bytes[4] & 0xFF) == 0x27 && (bytes[5] & 0xFF) == 0x1C) {
            return "application/x-7z-compressed";
        }
        // Windows Shell Link (.lnk) CLSID header 4C 00 00 00 01 14 02 00
        if (bytes.length >= 8 && bytes[0] == 0x4C && bytes[1] == 0x00 && bytes[2] == 0x00 && bytes[3] == 0x00
                && bytes[4] == 0x01 && bytes[5] == 0x14 && bytes[6] == 0x02 && bytes[7] == 0x00) {
            return "application/x-ms-shortcut";
        }
        // Sniff leading text for HTML / script smuggling disguised as non-HTML
        int previewLen = Math.min(bytes.length, 256);
        String head = new String(bytes, 0, previewLen, StandardCharsets.ISO_8859_1).trim().toLowerCase(Locale.ROOT);
        if (head.startsWith("<!doctype html") || head.startsWith("<html") || head.startsWith("<script")) {
            return "text/html";
        }
        return null;
    }

    private static boolean isSuspiciousMagicMismatch(String lowerFilename, String declaredMime, String detectedMime) {
        if (detectedMime == null) return false;
        String decl = declaredMime != null ? declaredMime.toLowerCase(Locale.ROOT) : "";
        boolean genericOctetStream = decl.isEmpty() || "application/octet-stream".equals(decl) || "application/binary".equals(decl);

        // Executables or HTML smuggling disguised under benign document/image extension or MIME type
        if ("application/x-dosexec".equals(detectedMime) || "application/x-elf".equals(detectedMime) || "application/x-ms-shortcut".equals(detectedMime)) {
            boolean declaredExec = decl.contains("msdownload") || decl.contains("dosexec") || decl.contains("executable") || decl.contains("shortcut");
            boolean execExt = lowerFilename.endsWith(".exe") || lowerFilename.endsWith(".dll") || lowerFilename.endsWith(".scr")
                    || lowerFilename.endsWith(".msi") || lowerFilename.endsWith(".lnk");
            return !(declaredExec || (genericOctetStream && execExt));
        }
        if ("text/html".equals(detectedMime)) {
            boolean htmlExt = lowerFilename.endsWith(".html") || lowerFilename.endsWith(".htm") || lowerFilename.endsWith(".svg");
            return !("text/html".equals(decl) && htmlExt);
        }
        if ("application/zip".equals(detectedMime) || "application/x-rar-compressed".equals(detectedMime) || "application/x-7z-compressed".equals(detectedMime)) {
            // OOXML (.docx, .xlsx, .pptx) and ODF (.odt, .ods) and .jar/.zip legitimately have ZIP magic bytes
            if ("application/zip".equals(detectedMime) && ZIP_LIKE_EXTENSIONS.stream().anyMatch(lowerFilename::endsWith)) {
                return false;
            }
            if (lowerFilename.endsWith(".rar") || lowerFilename.endsWith(".7z")) {
                return false;
            }
            // Archive masquerading as PDF, image, or plain text
            if (lowerFilename.matches(".*\\.(pdf|jpg|jpeg|png|gif|txt|csv|rtf)$")
                    || decl.equals("application/pdf") || decl.startsWith("image/") || decl.equals("text/plain")) {
                return true;
            }
        }
        return false;
    }

    public ArchiveSafetyGuard.ArchiveInspectionResult inspectZipSafely(byte[] zipBytes) {
        return archiveSafetyGuard.inspectZipSafely(zipBytes);
    }

    // =========================================================================
    // SECTION 5: HTML & URL FORENSICS (ENTITIES, CREDENTIALS, IDN, MULTI-URL, MALFORMED HTML)
    // =========================================================================

    private void extractHtmlLinks(String html, Map<String, ExtractedLink> links, String sourcePart) {
        // 1. Closed <a ...>innerHtml</a> elements (preserving visible text vs actual href destination)
        Matcher anchorMatcher = CLOSED_ANCHOR_PATTERN.matcher(html);
        while (anchorMatcher.find()) {
            Map<String, List<String>> attrs = parseTagAttributes(anchorMatcher.group(1));
            String rawHref = firstAttrValue(attrs, "href");
            String visibleText = UrlForensicsUtils.decodeHtmlEntities(
                    HTML_TAG_STRIP.matcher(anchorMatcher.group(2)).replaceAll(" "))
                    .replaceAll("\\s+", " ").trim();
            VisibleAnchorClaim visibleClaim = UrlForensicsUtils.inspectVisibleAnchorText(visibleText);

            if (rawHref != null && !rawHref.isBlank()) {
                ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(rawHref, false);
                if (parsed != null) {
                    recordAnchorOrAttributeLink(parsed, visibleText, visibleClaim, sourcePart, "HTML anchor", links);
                }
            }

            // Multiple URLs on the same <a> element (e.g. ping="url1 url2", data-saferedirecturl, data-url, data-href)
            extractExtraElementAttributeUrls("a", attrs, sourcePart, links);

            // Multiple URLs inside the visible inner text of a single <a> element
            for (String extraVisUrl : visibleClaim.additionalVisibleUrls()) {
                ParsedUrlInfo extraParsed = UrlForensicsUtils.inspectUrlCandidate(extraVisUrl, true);
                if (extraParsed != null) {
                    recordStandaloneLink(extraParsed, extraVisUrl, sourcePart, "Additional URL in anchor text", links);
                }
            }
        }

        // 2. Scan ALL HTML opening tags (including unclosed/malformed <a>, <area>, <form>, <button>, <iframe>, <meta refresh>, srcset, ping)
        Matcher tagMatcher = ANY_HTML_TAG_PATTERN.matcher(html);
        while (tagMatcher.find()) {
            String tag = tagMatcher.group(1).toLowerCase(Locale.ROOT);
            Map<String, List<String>> attrs = parseTagAttributes(tagMatcher.group(2));

            switch (tag) {
                case "a", "area", "base" -> {
                    String href = firstAttrValue(attrs, "href");
                    if (href != null) {
                        ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(href, false);
                        if (parsed != null) {
                            recordStandaloneLink(parsed, "<" + tag + " href>", sourcePart,
                                    "a".equals(tag) ? "Malformed/unclosed HTML <a> tag" : ("HTML <" + tag + "> element"), links);
                        }
                    }
                    extractExtraElementAttributeUrls(tag, attrs, sourcePart, links);
                }
                case "form" -> {
                    String action = firstAttrValue(attrs, "action");
                    if (action != null) {
                        ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(action, false);
                        if (parsed != null) {
                            recordStandaloneLink(parsed, "<form action>", sourcePart, "HTML <form action> submission target", links);
                        }
                    }
                    extractExtraElementAttributeUrls(tag, attrs, sourcePart, links);
                }
                case "button", "input" -> {
                    String formAction = firstAttrValue(attrs, "formaction");
                    if (formAction != null) {
                        ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(formAction, false);
                        if (parsed != null) {
                            recordStandaloneLink(parsed, "<" + tag + " formaction>", sourcePart, "HTML formaction override target", links);
                        }
                    }
                    extractExtraElementAttributeUrls(tag, attrs, sourcePart, links);
                }
                case "iframe", "frame", "embed", "script" -> {
                    String src = firstAttrValue(attrs, "src");
                    if (src != null) {
                        ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(src, false);
                        if (parsed != null) {
                            recordStandaloneLink(parsed, "<" + tag + " src>", sourcePart, "Embedded <" + tag + " src> external resource", links);
                        }
                    }
                    extractExtraElementAttributeUrls(tag, attrs, sourcePart, links);
                }
                case "object" -> {
                    String dataAttr = firstAttrValue(attrs, "data");
                    if (dataAttr != null) {
                        ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(dataAttr, false);
                        if (parsed != null) {
                            recordStandaloneLink(parsed, "<object data>", sourcePart, "HTML <object data> external target", links);
                        }
                    }
                }
                case "meta" -> {
                    String equiv = firstAttrValue(attrs, "http-equiv");
                    String content = firstAttrValue(attrs, "content");
                    if (equiv != null && "refresh".equalsIgnoreCase(equiv.trim()) && content != null) {
                        String decodedContent = UrlForensicsUtils.decodeHtmlEntities(content);
                        Matcher rm = META_REFRESH_URL_PATTERN.matcher(decodedContent);
                        if (rm.find()) {
                            String metaUrl = rm.group(1) != null ? rm.group(1) : (rm.group(2) != null ? rm.group(2) : rm.group(3));
                            ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(metaUrl, false);
                            if (parsed != null) {
                                recordStandaloneLink(parsed, "<meta http-equiv=refresh>", sourcePart, "HTML <meta refresh> client redirect target", links);
                            }
                        }
                    }
                }
                default -> extractExtraElementAttributeUrls(tag, attrs, sourcePart, links);
            }
        }

        // 3. Extract bare and defanged URLs from visible HTML text outside closed <a> tags
        String withoutClosedAnchors = CLOSED_ANCHOR_PATTERN.matcher(html).replaceAll(" ");
        String visibleOutsideAnchors = UrlForensicsUtils.decodeHtmlEntities(
                HTML_TAG_STRIP.matcher(withoutClosedAnchors).replaceAll(" "));
        extractPlainLinks(visibleOutsideAnchors, links, sourcePart);
    }

    private void extractExtraElementAttributeUrls(
            String tagName,
            Map<String, List<String>> attrs,
            String sourcePart,
            Map<String, ExtractedLink> links
    ) {
        // Space-separated ping attribute URLs (HTML5 hyperlink auditing — can contain multiple URLs on one element)
        for (String pingVal : attrs.getOrDefault("ping", List.of())) {
            String decoded = UrlForensicsUtils.decodeHtmlEntities(pingVal);
            for (String token : decoded.trim().split("\\s+")) {
                ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(token, false);
                if (parsed != null) {
                    recordStandaloneLink(parsed, "<" + tagName + " ping>", sourcePart, "HTML ping tracking/callback attribute", links);
                }
            }
        }
        // Comma-separated srcset URLs (e.g. srcset="https://a.example/1.png 1x, https://b.example/2.png 2x")
        for (String srcsetVal : attrs.getOrDefault("srcset", List.of())) {
            String decoded = UrlForensicsUtils.decodeHtmlEntities(srcsetVal);
            for (String entry : decoded.split(",")) {
                String trimmed = entry.trim();
                if (trimmed.isEmpty()) continue;
                String firstToken = trimmed.split("\\s+")[0];
                ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(firstToken, false);
                if (parsed != null) {
                    recordStandaloneLink(parsed, "<" + tagName + " srcset>", sourcePart, "HTML srcset candidate URL", links);
                }
            }
        }
        // Unusual / custom redirect or data attributes on the same element
        for (String customAttr : List.of("data-url", "data-href", "data-target", "data-saferedirecturl", "longdesc", "cite")) {
            for (String val : attrs.getOrDefault(customAttr, List.of())) {
                ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(val, true);
                if (parsed != null) {
                    recordStandaloneLink(parsed, "<" + tagName + " " + customAttr + ">", sourcePart,
                            "HTML " + customAttr + " attribute URL", links);
                }
            }
        }
    }

    private void recordAnchorOrAttributeLink(
            ParsedUrlInfo parsed,
            String visibleText,
            VisibleAnchorClaim visibleClaim,
            String sourcePart,
            String baseLabel,
            Map<String, ExtractedLink> links
    ) {
        String targetHost = parsed.targetAsciiHost();
        String displayHost = visibleClaim != null ? visibleClaim.displayAsciiHost() : null;
        String visibleUrl = visibleClaim != null ? visibleClaim.visibleUrl() : null;

        boolean mismatch = false;
        if (displayHost != null && targetHost != null) {
            String targetRoot = DomainUtils.extractRegistrableDomain(targetHost);
            String displayRoot = DomainUtils.extractRegistrableDomain(displayHost);
            String effectiveTarget = targetRoot != null ? targetRoot : targetHost;
            String effectiveDisplay = displayRoot != null ? displayRoot : displayHost;
            if (!effectiveTarget.equalsIgnoreCase(effectiveDisplay)) {
                mismatch = true;
            }
        }

        String note = buildUrlForensicNote(baseLabel, parsed, mismatch, displayHost);
        String cleanVisible = (visibleText == null || visibleText.isBlank()) ? "(no text)" : visibleText;
        String key = parsed.defangedUrl() + "|" + (mismatch ? "M" : "N") + "|" + cleanVisible;
        links.putIfAbsent(key, new ExtractedLink(
                parsed.normalizedUrl(),
                parsed.defangedUrl(),
                cleanVisible,
                targetHost,
                displayHost,
                mismatch,
                parsed.punycodeOrIdn(),
                parsed.decodedUnicodeHost(),
                sourcePart,
                note,
                null,
                parsed.normalizedUrl(),
                visibleUrl,
                parsed.embeddedCredentials(),
                parsed.entityDecoded(),
                parsed.percentEncoded(),
                parsed.defangedInSource()
        ));
    }

    private void recordStandaloneLink(
            ParsedUrlInfo parsed,
            String displayLabel,
            String sourcePart,
            String baseLabel,
            Map<String, ExtractedLink> links
    ) {
        boolean alreadyCaptured = links.values().stream()
                .anyMatch(ex -> ex.defangedUrl().equalsIgnoreCase(parsed.defangedUrl()));
        if (alreadyCaptured) {
            return;
        }
        String note = buildUrlForensicNote(baseLabel, parsed, false, null);
        links.put(parsed.defangedUrl(), new ExtractedLink(
                parsed.defangedInSource() ? parsed.originalRaw() : parsed.normalizedUrl(),
                parsed.defangedUrl(),
                displayLabel != null ? displayLabel : parsed.defangedUrl(),
                parsed.targetAsciiHost(),
                null,
                false,
                parsed.punycodeOrIdn(),
                parsed.decodedUnicodeHost(),
                sourcePart,
                note,
                null,
                parsed.normalizedUrl(),
                null,
                parsed.embeddedCredentials(),
                parsed.entityDecoded(),
                parsed.percentEncoded(),
                parsed.defangedInSource()
        ));
    }

    private static String buildUrlForensicNote(
            String baseLabel,
            ParsedUrlInfo parsed,
            boolean deceptiveMismatch,
            String displayHost
    ) {
        List<String> parts = new ArrayList<>();
        if (deceptiveMismatch) {
            parts.add("Deceptive anchor mismatch: visible text claims " + displayHost + ", actual href targets " + parsed.targetAsciiHost());
        }
        if (parsed.embeddedCredentials()) {
            parts.add("Embedded authority credentials ('" + parsed.embeddedUserInfo() + "@' precedes actual host " + parsed.targetAsciiHost() + ")");
        }
        if (parsed.punycodeOrIdn()) {
            parts.add("Punycode/IDN host (" + parsed.targetAsciiHost() + " -> " + parsed.decodedUnicodeHost() + ")");
        }
        if (parsed.entityDecoded()) {
            parts.add("HTML entity-encoded URL");
        }
        if (parsed.percentEncoded()) {
            parts.add("Percent-encoded URL characters");
        }
        if (parsed.defangedInSource()) {
            parts.add("Defanged URL in message text");
        }
        if (parts.isEmpty()) {
            return baseLabel;
        }
        return String.join("; ", parts);
    }

    private static Map<String, List<String>> parseTagAttributes(String attrSegment) {
        Map<String, List<String>> map = new LinkedHashMap<>();
        if (attrSegment == null || attrSegment.isBlank()) return map;
        Matcher m = HTML_ATTR_KV_PATTERN.matcher(attrSegment);
        while (m.find()) {
            String key = m.group(1).toLowerCase(Locale.ROOT);
            String val = m.group(2) != null ? m.group(2) : (m.group(3) != null ? m.group(3) : m.group(4));
            if (val != null) {
                map.computeIfAbsent(key, k -> new ArrayList<>()).add(val);
            }
        }
        return map;
    }

    private static String firstAttrValue(Map<String, List<String>> attrs, String name) {
        List<String> list = attrs.get(name);
        return (list == null || list.isEmpty()) ? null : list.get(0);
    }

    private void extractPlainLinks(String text, Map<String, ExtractedLink> links, String sourcePart) {
        if (text == null || text.isBlank()) return;

        // 1. Standard http(s):// and defanged hxxp(s):// or http(s)[:]// URLs
        Matcher m = UrlForensicsUtils.TEXT_URL_CANDIDATE_PATTERN.matcher(text);
        while (m.find()) {
            ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(m.group(0), false);
            if (parsed != null) {
                recordStandaloneLink(parsed, parsed.defangedUrl(), sourcePart, "Bare URL", links);
            }
        }

        // 2. Bare defanged domain URLs without scheme (e.g. login-update[.]evil[.]example/verify)
        Matcher dm = UrlForensicsUtils.DEFANGED_DOMAIN_URL_PATTERN.matcher(text);
        while (dm.find()) {
            String cand = dm.group(1);
            // Skip email addresses like user@domain[.]com where '@' precedes the match
            int start = dm.start(1);
            if (start > 0 && text.charAt(start - 1) == '@') continue;
            ParsedUrlInfo parsed = UrlForensicsUtils.inspectUrlCandidate(cand, true);
            if (parsed != null) {
                recordStandaloneLink(parsed, parsed.defangedUrl(), sourcePart, "Defanged URL", links);
            }
        }
    }

    private double computeTokenSimilarity(String a, String b) {
        Set<String> setA = tokenize(a);
        Set<String> setB = tokenize(b);
        if (setA.isEmpty() || setB.isEmpty()) return 1.0;
        Set<String> inter = new HashSet<>(setA);
        inter.retainAll(setB);
        Set<String> union = new HashSet<>(setA);
        union.addAll(setB);
        return union.isEmpty() ? 1.0 : (double) inter.size() / union.size();
    }

    private Set<String> tokenize(String s) {
        String norm = s.toLowerCase(Locale.ROOT).replaceAll("[^\\p{L}\\p{N}]+", " ").trim();
        if (norm.isEmpty()) return Set.of();
        Set<String> tokens = new HashSet<>();
        for (String t : Arrays.asList(norm.split("\\s+"))) if (t.length() >= 3) tokens.add(t);
        return tokens;
    }

    // =========================================================================
    // RFC 2045 BASE64 & QUOTED-PRINTABLE DECODING WITH DIAGNOSTICS
    // =========================================================================

    private record DecodedPayload(byte[] bytes, boolean malformed, String diagnostic) {}

    private DecodedPayload decodeBodyWithDiagnostics(String body, String transferEncoding, CharsetResolution charsetRes) {
        if (transferEncoding != null && !transferEncoding.isBlank()) {
            String enc = transferEncoding.trim().toLowerCase(Locale.ROOT);
            if (enc.contains("base64")) {
                return decodeBase64Tolerant(body);
            }
            if (enc.contains("quoted-printable")) {
                return decodeQuotedPrintableWithDiagnostics(body);
            }
        }
        // Unencoded (7bit / 8bit / binary / omitted CTE):
        // If a non-UTF-8 legacy single-byte charset is explicitly declared and chars are 0x00..0xFF
        // (from OriginalArtifact's ISO-8859-1 fallback on raw 8-bit octets), recover exact 1:1 wire bytes.
        if (charsetRes != null
                && charsetRes.explicitlyDeclared()
                && charsetRes.supported()
                && !StandardCharsets.UTF_8.equals(charsetRes.charset())
                && isPureLatin1(body)) {
            return new DecodedPayload(body.getBytes(StandardCharsets.ISO_8859_1), false, null);
        }
        return new DecodedPayload(body.getBytes(StandardCharsets.UTF_8), false, null);
    }

    private static boolean isPureLatin1(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0xFF) return false;
        }
        return true;
    }

    private static DecodedPayload decodeBase64Tolerant(String raw) {
        StringBuilder clean = new StringBuilder(raw.length());
        boolean sawNoise = false;
        boolean sawPad = false;
        boolean dataAfterPad = false;

        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f') {
                continue;
            }
            boolean isAlphabet = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '+' || c == '/';
            if (isAlphabet) {
                if (sawPad) {
                    dataAfterPad = true;
                }
                clean.append(c);
            } else if (c == '=') {
                sawPad = true;
            } else {
                sawNoise = true;
            }
        }

        if (clean.isEmpty()) {
            boolean nonWhitespaceInput = !raw.trim().isEmpty();
            return new DecodedPayload(new byte[0], nonWhitespaceInput,
                    nonWhitespaceInput ? "Base64 body contained no valid Base64 alphabet characters" : null);
        }

        boolean truncatedQuantum = false;
        int rem = clean.length() % 4;
        if (rem == 1) {
            // Trailing single 6-bit symbol cannot form a complete octet; drop dangling nibble and flag truncation
            clean.setLength(clean.length() - 1);
            truncatedQuantum = true;
        } else if (rem == 2) {
            if (!sawPad) truncatedQuantum = true;
            clean.append("==");
        } else if (rem == 3) {
            if (!sawPad) truncatedQuantum = true;
            clean.append("=");
        }

        try {
            byte[] out = clean.isEmpty() ? new byte[0] : Base64.getDecoder().decode(clean.toString());
            boolean malformed = sawNoise || dataAfterPad || truncatedQuantum;
            String diag = !malformed ? null
                    : (truncatedQuantum ? "Truncated Base64 stream (missing padding or incomplete 4-char quantum)"
                    : (dataAfterPad ? "Malformed Base64 padding '=' appeared mid-stream"
                    : "Non-Base64 characters ignored per RFC 2045 §6.8"));
            return new DecodedPayload(out, malformed, diag);
        } catch (IllegalArgumentException e) {
            return new DecodedPayload(raw.getBytes(StandardCharsets.UTF_8), true, "Unrecoverable Base64 decode error");
        }
    }

    private static DecodedPayload decodeQuotedPrintableWithDiagnostics(String input) {
        // RFC 2045 §6.7: soft line break is '=' followed by optional transport padding [ \t]* and CRLF/LF
        String unwrapped = input.replaceAll("=[ \\t]*\\r?\\n", "");
        // Trailing '=' at very end of part is an incomplete soft break
        boolean malformed = false;
        if (unwrapped.endsWith("=")) {
            unwrapped = unwrapped.substring(0, unwrapped.length() - 1);
            malformed = true;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(unwrapped.length());
        byte[] bytes = isPureLatin1(unwrapped)
                ? unwrapped.getBytes(StandardCharsets.ISO_8859_1)
                : unwrapped.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] == '=') {
                if (i + 2 < bytes.length) {
                    int hi = Character.digit((char) (bytes[i + 1] & 0xFF), 16);
                    int lo = Character.digit((char) (bytes[i + 2] & 0xFF), 16);
                    if (hi >= 0 && lo >= 0) {
                        out.write((hi << 4) | lo);
                        i += 2;
                        continue;
                    }
                }
                // RFC 2045 §6.7 robust decoder recommendation: preserve invalid '=XY' sequence literally
                malformed = true;
            }
            out.write(bytes[i]);
        }
        return new DecodedPayload(out.toByteArray(), malformed,
                malformed ? "Invalid Quoted-Printable '=' escape sequence preserved literally" : null);
    }

    private record MimeTypeResolution(String mimeType, boolean invalidDeclaration) {}

    private static MimeTypeResolution resolveMimeType(String contentType, String fallbackDefault) {
        String def = (fallbackDefault != null && !fallbackDefault.isBlank()) ? fallbackDefault : "text/plain";
        if (contentType == null || contentType.isBlank()) {
            return new MimeTypeResolution(def, false);
        }
        int semi = contentType.indexOf(';');
        String rawPrimary = (semi >= 0 ? contentType.substring(0, semi) : contentType).trim().toLowerCase(Locale.ROOT);
        // Strip any RFC 5322 comment inside primary type token
        int paren = rawPrimary.indexOf('(');
        if (paren >= 0) {
            rawPrimary = rawPrimary.substring(0, paren).trim();
        }
        if (rawPrimary.isEmpty() || !VALID_MIME_TYPE_SYNTAX.matcher(rawPrimary).matches()) {
            return new MimeTypeResolution(def, true);
        }
        return new MimeTypeResolution(rawPrimary, false);
    }

    private static String extractAttr(Pattern p, String text) {
        Matcher m = p.matcher(text);
        if (m.find()) {
            for (int i = 1; i <= m.groupCount(); i++) if (m.group(i) != null) return m.group(i).trim();
        }
        return null;
    }

    private static Integer extractIntAttr(Pattern p, String text) {
        Matcher m = p.matcher(text);
        if (m.find()) {
            try { return Integer.parseInt(m.group(1)); } catch (NumberFormatException ignored) {}
        }
        return null;
    }

    private static String cleanCid(String cid) {
        return cid == null ? null : cid.replaceAll("[<>\\s]", "");
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "..." : s;
    }
}
