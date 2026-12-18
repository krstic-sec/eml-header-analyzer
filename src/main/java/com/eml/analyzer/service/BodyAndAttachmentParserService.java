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

    private static final Pattern BOUNDARY_PATTERN = Pattern.compile("(?i)boundary\\s*=\\s*(?:\"([^\"]+)\"|([^;\\s]+))");
    private static final Pattern FILENAME_PATTERN = Pattern.compile("(?i)(?:file)?name\\*?\\s*=\\s*(?:\"([^\"]+)\"|([^;\\s]+))");
    private static final Pattern ANCHOR_PATTERN = Pattern.compile(
            "(?is)<a\\b[^>]{0,4096}?href\\s*=\\s*(?:\"([^\"]{0,4096})\"|'([^']{0,4096})'|([^\\s>]{1,4096}))[^>]{0,4096}>(.{0,8192}?)</a>"
    );
    private static final Pattern IMG_TAG_PATTERN = Pattern.compile("(?is)<img\\b([^>]*?)>");
    private static final Pattern SRC_ATTR_PATTERN = Pattern.compile("(?i)\\bsrc\\s*=\\s*(?:\"([^\"]+)\"|'([^']+)'|([^\\s>]+))");
    private static final Pattern WIDTH_ATTR_PATTERN = Pattern.compile("(?i)\\bwidth\\s*=\\s*['\"]?(\\d+)(?:px)?['\"]?");
    private static final Pattern HEIGHT_ATTR_PATTERN = Pattern.compile("(?i)\\bheight\\s*=\\s*['\"]?(\\d+)(?:px)?['\"]?");
    private static final Pattern STYLE_ATTR_PATTERN = Pattern.compile("(?i)\\bstyle\\s*=\\s*(?:\"([^\"]+)\"|'([^']+)')");
    private static final Pattern RAW_URL_PATTERN = Pattern.compile("(?i)\\b(https?://[^\\s<>\"'\\)\\]]+)");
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
            ".html", ".htm", ".svg", ".zip", ".rar", ".7z"
    );

    private static final Set<String> ZIP_LIKE_EXTENSIONS = Set.of(
            ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".jar"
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
            String htmlBodyPreview
    ) {}

    public BodyAnalysis parse(List<HeaderEntry> topHeaders, String rawBody) {
        if (rawBody == null || rawBody.isBlank()) {
            MimeNode root = new MimeNode("1", cleanMimeType(EmailHeaderUtils.findFirstHeader(topHeaders, "Content-Type")),
                    "inline", null, null, EmailHeaderUtils.findFirstHeader(topHeaders, "Content-Transfer-Encoding"), 0, List.of());
            return new BodyAnalysis(List.of(), List.of(), List.of(), List.of(), root, false, null, List.of(), null);
        }

        Map<String, ExtractedLink> uniqueLinks = new LinkedHashMap<>();
        List<TrackingPixel> trackingPixels = new ArrayList<>();
        List<QrCodeFinding> qrFindings = new ArrayList<>();
        List<AttachmentInfo> attachments = new ArrayList<>();
        List<HtmlObfuscationFinding> htmlFindings = new ArrayList<>();
        StringBuilder plainAccumulator = new StringBuilder();
        StringBuilder htmlTextAccumulator = new StringBuilder();
        StringBuilder rawHtmlPreview = new StringBuilder();

        String contentType = EmailHeaderUtils.findFirstHeader(topHeaders, "Content-Type");
        String transferEncoding = EmailHeaderUtils.findFirstHeader(topHeaders, "Content-Transfer-Encoding");
        String disposition = EmailHeaderUtils.findFirstHeader(topHeaders, "Content-Disposition");
        String contentId = EmailHeaderUtils.findFirstHeader(topHeaders, "Content-ID");

        ParseBudget budget = new ParseBudget();
        MimeNode mimeTree = processPart(
                "1", contentType, transferEncoding, disposition, contentId, rawBody,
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
                mimeTree, multipartMismatch, similarity, htmlFindings, previewHtml
        );
    }

    private static final class ParseBudget {
        int totalParts = 0;
        boolean limitNoted = false;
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

    private MimeNode processPart(
            String partId, String contentType, String transferEncoding, String disposition, String contentId, String body,
            Map<String, ExtractedLink> links, List<TrackingPixel> trackingPixels, List<QrCodeFinding> qrFindings,
            List<AttachmentInfo> attachments, List<HtmlObfuscationFinding> htmlFindings,
            StringBuilder plainAccumulator, StringBuilder htmlTextAccumulator, StringBuilder rawHtmlPreview,
            int depth, ParseBudget budget
    ) {
        String mime = cleanMimeType(contentType);
        String rawFilename = extractFilename(disposition, contentType);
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
        if (body == null || body.isBlank()) {
            return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, 0, List.of());
        }

        String ctLower = contentType != null ? contentType.toLowerCase(Locale.ROOT) : "text/plain";
        if (ctLower.contains("multipart/")) {
            String boundary = extractParam(BOUNDARY_PATTERN, contentType);
            List<MimeNode> children = new ArrayList<>();
            if (boundary != null && !boundary.isBlank()) {
                String delimiter = "--" + boundary;
                String[] sections = body.split(Pattern.quote(delimiter), MAX_PARTS_PER_MULTIPART + 3);
                int childIdx = 1;
                for (int i = 1; i < sections.length; i++) {
                    String section = sections[i];
                    if (section.startsWith("--") || section.trim().isEmpty()) continue;
                    if (childIdx > MAX_PARTS_PER_MULTIPART || budget.totalParts >= MAX_TOTAL_MIME_PARTS) {
                        recordMimeLimitFinding(htmlFindings, budget,
                                "Multipart section exceeded per-container part limit (" + MAX_PARTS_PER_MULTIPART + ").");
                        break;
                    }
                    if (section.startsWith("\r\n")) section = section.substring(2);
                    else if (section.startsWith("\n")) section = section.substring(1);
                    if (section.endsWith("\r\n")) section = section.substring(0, section.length() - 2);
                    else if (section.endsWith("\n")) section = section.substring(0, section.length() - 1);

                    EmailHeaderUtils.SplitEml partSplit = EmailHeaderUtils.splitAndExtract(section);
                    children.add(processPart(
                            partId + "." + childIdx++,
                            EmailHeaderUtils.findFirstHeader(partSplit.headers(), "Content-Type"),
                            EmailHeaderUtils.findFirstHeader(partSplit.headers(), "Content-Transfer-Encoding"),
                            EmailHeaderUtils.findFirstHeader(partSplit.headers(), "Content-Disposition"),
                            EmailHeaderUtils.findFirstHeader(partSplit.headers(), "Content-ID"),
                            partSplit.rawBody(), links, trackingPixels, qrFindings, attachments, htmlFindings,
                            plainAccumulator, htmlTextAccumulator, rawHtmlPreview, depth + 1, budget
                    ));
                }
            }
            return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, body.length(), children);
        }

        byte[] decodedBytes = decodeBody(body, transferEncoding);
        boolean isAttachment = (disposition != null && disposition.toLowerCase(Locale.ROOT).contains("attachment"))
                || (rawFilename != null && !ctLower.startsWith("text/plain") && !ctLower.startsWith("text/html"))
                || (rawFilename != null && disposition != null && disposition.toLowerCase(Locale.ROOT).contains("filename"));

        if (isAttachment) {
            if (attachments.size() >= MAX_ATTACHMENTS) {
                recordMimeLimitFinding(htmlFindings, budget,
                        "Attachment count exceeded safety limit (" + MAX_ATTACHMENTS + "); excess attachments skipped.");
            } else {
                String rawEffectiveName = rawFilename != null ? rawFilename : "unnamed-" + partId + ".bin";
                String safeDisplay = FilenameSanitizer.sanitizeDisplayFilename(rawEffectiveName, "unnamed-" + partId + ".bin");
                String sha256 = EmailHeaderUtils.sha256Hex(decodedBytes);
                AttachmentInspection insp = inspectAttachment(rawEffectiveName, mime, decodedBytes);
                attachments.add(new AttachmentInfo(
                        safeDisplay, mime, decodedBytes.length, sha256,
                        insp.suspicious(), insp.rtlo(), insp.doubleExt(), insp.encryptedZip(), insp.zipBomb(),
                        insp.note(), null, null
                ));
            }
        }

        if (mime.startsWith("image/") || (safeFilename != null && safeFilename.toLowerCase(Locale.ROOT).matches(".*\\.(png|jpg|jpeg|gif|bmp|webp)$"))) {
            String imgLabel = safeFilename != null ? safeFilename : (contentId != null ? "cid:" + cleanCid(contentId) : "inline-image-" + partId);
            scanImageForQr(imgLabel, decodedBytes, qrFindings, links);
        }

        if (ctLower.contains("text/html")) {
            String htmlText = new String(decodedBytes, StandardCharsets.UTF_8);
            String inspectHtml = htmlText.length() > MAX_HTML_INSPECT_CHARS
                    ? htmlText.substring(0, MAX_HTML_INSPECT_CHARS)
                    : htmlText;
            if (!isAttachment && rawHtmlPreview.length() == 0) rawHtmlPreview.append(inspectHtml);
            if (!isAttachment) {
                String visible = decodeHtmlEntities(HTML_TAG_STRIP.matcher(inspectHtml).replaceAll(" ")).replaceAll("\\s+", " ").trim();
                htmlTextAccumulator.append(' ').append(visible);
            }
            extractHtmlLinks(inspectHtml, links, isAttachment ? "attachment:" + safeFilename : "text/html");
            detectTrackingPixels(inspectHtml, trackingPixels);
            detectHtmlObfuscation(inspectHtml, htmlFindings);
        } else if (ctLower.contains("text/plain") || contentType == null) {
            String plainText = new String(decodedBytes, StandardCharsets.UTF_8);
            String inspectPlain = plainText.length() > MAX_HTML_INSPECT_CHARS
                    ? plainText.substring(0, MAX_HTML_INSPECT_CHARS)
                    : plainText;
            plainAccumulator.append(' ').append(inspectPlain);
            extractPlainLinks(inspectPlain, links, "text/plain");
        }

        return new MimeNode(partId, mime, dispClean, safeFilename, cleanCid(contentId), transferEncoding, decodedBytes.length, List.of());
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
                boolean isUrl = payload.toLowerCase(Locale.ROOT).startsWith("http://") || payload.toLowerCase(Locale.ROOT).startsWith("https://");
                String defanged = isUrl ? DefangUtils.defangUrl(payload) : payload;
                String host = isUrl ? DefangUtils.extractHost(payload) : null;
                qrFindings.add(new QrCodeFinding(sourceName, payload, defanged, isUrl, host));

                if (isUrl) {
                    boolean puny = DomainUtils.isPunycodeOrIdn(host);
                    links.putIfAbsent("qr|" + defanged, new ExtractedLink(
                            payload, defanged, "[QR_CODE_PAYLOAD in " + sourceName + "]",
                            host, host, false, puny, puny ? DomainUtils.decodePunycode(host) : host,
                            "qr:" + sourceName, "URL decoded from embedded QR code (Quishing indicator)", null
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
            String src = extractAttr(SRC_ATTR_PATTERN, attrs);
            if (src == null || src.isBlank() || src.toLowerCase(Locale.ROOT).startsWith("cid:")) continue;
            if (!src.toLowerCase(Locale.ROOT).startsWith("http://") && !src.toLowerCase(Locale.ROOT).startsWith("https://")) continue;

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
                String defanged = DefangUtils.defangUrl(src);
                if (seen.add(defanged)) {
                    String snippet = imgMatcher.group(0);
                    if (snippet.length() > 140) snippet = snippet.substring(0, 140) + "...";
                    pixels.add(new TrackingPixel(defanged, DefangUtils.extractHost(src), String.join(", ", reasons), snippet));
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

    private record AttachmentInspection(boolean suspicious, boolean rtlo, boolean doubleExt, boolean encryptedZip, boolean zipBomb, String note) {}

    public AttachmentInspection inspectAttachment(String filename, String mime, byte[] bytes) {
        List<String> notes = new ArrayList<>();
        boolean rtlo = filename.indexOf('\u202E') >= 0 || filename.indexOf('\u202D') >= 0 || filename.indexOf('\u200F') >= 0;
        if (rtlo) notes.add("RTLO_FILENAME: Unicode Right-to-Left Override character (U+202E) detected in filename");

        String stripped = filename.replaceAll("[\u202E\u202D\u200F\u200E]", "");
        String lower = stripped.toLowerCase(Locale.ROOT);
        boolean doubleExt = lower.matches(".*\\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt)\\.(html?|exe|js|vbs|scr|bat|ps1|zip|lnk|iso|hta)$");
        if (doubleExt) notes.add("Double file extension masquerading technique");

        boolean dangerousExt = false;
        for (String ext : DANGEROUS_EXTENSIONS) {
            if (lower.endsWith(ext)) {
                dangerousExt = true;
                notes.add("High-risk file extension (" + ext + ")");
                break;
            }
        }

        boolean encryptedZip = false;
        boolean zipBomb = false;
        boolean isZipMagic = bytes.length >= 4 && bytes[0] == 0x50 && bytes[1] == 0x4B && (bytes[2] == 0x03 || bytes[2] == 0x05);
        boolean isZipExt = ZIP_LIKE_EXTENSIONS.stream().anyMatch(lower::endsWith);
        if (isZipMagic || isZipExt || (mime != null && (mime.contains("zip") || mime.contains("officedocument")))) {
            ArchiveSafetyGuard.ArchiveInspectionResult scan = archiveSafetyGuard.inspectZipSafely(bytes);
            encryptedZip = scan.encrypted();
            zipBomb = scan.zipBomb();
            if (encryptedZip) notes.add("ENCRYPTED_ZIP: password-protected archive evades automated inspection");
            if (zipBomb) notes.add("ZIP_BOMB_DETECTED: " + (scan.reason() != null ? scan.reason() : "archive safety limit exceeded"));
            if (scan.malformed()) notes.add("Malformed ZIP structure (" + scan.reason() + ")");
        }

        if (mime != null && (mime.contains("javascript") || mime.contains("x-msdownload") || mime.contains("text/html"))) {
            if (!dangerousExt) notes.add("High-risk MIME type (" + mime + ")");
            dangerousExt = true;
        }

        boolean suspicious = rtlo || doubleExt || dangerousExt || encryptedZip || zipBomb;
        return new AttachmentInspection(suspicious, rtlo, doubleExt, encryptedZip, zipBomb,
                notes.isEmpty() ? "Standard attachment" : String.join("; ", notes));
    }

    public ArchiveSafetyGuard.ArchiveInspectionResult inspectZipSafely(byte[] zipBytes) {
        return archiveSafetyGuard.inspectZipSafely(zipBytes);
    }

    private void extractHtmlLinks(String html, Map<String, ExtractedLink> links, String sourcePart) {
        Matcher anchorMatcher = ANCHOR_PATTERN.matcher(html);
        while (anchorMatcher.find()) {
            String href = anchorMatcher.group(1) != null ? anchorMatcher.group(1)
                    : (anchorMatcher.group(2) != null ? anchorMatcher.group(2) : anchorMatcher.group(3));
            if (href == null || href.isBlank()) continue;
            href = decodeHtmlEntities(href.trim());
            if (!href.toLowerCase(Locale.ROOT).startsWith("http://") && !href.toLowerCase(Locale.ROOT).startsWith("https://")) continue;

            String visibleText = decodeHtmlEntities(HTML_TAG_STRIP.matcher(anchorMatcher.group(4)).replaceAll(" ")).replaceAll("\\s+", " ").trim();
            String targetHost = DefangUtils.extractHost(href);
            String displayHost = DefangUtils.extractHostIfUrlLikeText(visibleText);
            boolean puny = DomainUtils.isPunycodeOrIdn(targetHost);
            String decodedHost = puny ? DomainUtils.decodePunycode(targetHost) : targetHost;

            boolean mismatch = false;
            String note = puny ? "Punycode/IDN host (" + decodedHost + ")" : "HTML anchor";
            if (displayHost != null && targetHost != null) {
                String targetRoot = DomainUtils.extractRegistrableDomain(targetHost);
                String displayRoot = DomainUtils.extractRegistrableDomain(displayHost);
                if (targetRoot != null && displayRoot != null && !targetRoot.equalsIgnoreCase(displayRoot)) {
                    mismatch = true;
                    note = "Deceptive anchor mismatch: visible text claims " + displayHost + ", actual href targets " + targetHost;
                }
            }

            String defanged = DefangUtils.defangUrl(href);
            String key = defanged + "|" + (mismatch ? "M" : "N") + "|" + visibleText;
            links.putIfAbsent(key, new ExtractedLink(
                    href, defanged, visibleText.isBlank() ? "(no text)" : visibleText,
                    targetHost, displayHost, mismatch, puny, decodedHost, sourcePart, note, null
            ));
        }

        String withoutAnchors = ANCHOR_PATTERN.matcher(html).replaceAll(" ");
        extractPlainLinks(HTML_TAG_STRIP.matcher(withoutAnchors).replaceAll(" "), links, sourcePart);
    }

    private void extractPlainLinks(String text, Map<String, ExtractedLink> links, String sourcePart) {
        Matcher m = RAW_URL_PATTERN.matcher(text);
        while (m.find()) {
            String rawUrl = m.group(1).replaceAll("[.,;:!?]+$", "");
            String targetHost = DefangUtils.extractHost(rawUrl);
            String defanged = DefangUtils.defangUrl(rawUrl);
            boolean puny = DomainUtils.isPunycodeOrIdn(targetHost);
            String decodedHost = puny ? DomainUtils.decodePunycode(targetHost) : targetHost;

            boolean alreadyCaptured = links.values().stream().anyMatch(ex -> ex.defangedUrl().equalsIgnoreCase(defanged));
            if (!alreadyCaptured) {
                links.put(defanged, new ExtractedLink(
                        rawUrl, defanged, defanged, targetHost, targetHost, false,
                        puny, decodedHost, sourcePart, puny ? "Punycode/IDN URL (" + decodedHost + ")" : "Bare URL", null
                ));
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

    private byte[] decodeBody(String body, String transferEncoding) {
        if (transferEncoding == null) return body.getBytes(StandardCharsets.UTF_8);
        String enc = transferEncoding.trim().toLowerCase(Locale.ROOT);
        if (enc.contains("base64")) {
            try {
                return Base64.getMimeDecoder().decode(body.replaceAll("\\s+", ""));
            } catch (IllegalArgumentException e) {
                return body.getBytes(StandardCharsets.UTF_8);
            }
        }
        if (enc.contains("quoted-printable")) return decodeQuotedPrintable(body);
        return body.getBytes(StandardCharsets.UTF_8);
    }

    private byte[] decodeQuotedPrintable(String input) {
        String unwrapped = input.replace("=\r\n", "").replace("=\n", "");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] bytes = unwrapped.getBytes(StandardCharsets.ISO_8859_1);
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] == '=' && i + 2 < bytes.length) {
                int hi = Character.digit((char) bytes[i + 1], 16);
                int lo = Character.digit((char) bytes[i + 2], 16);
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            out.write(bytes[i]);
        }
        return out.toByteArray();
    }

    private String extractFilename(String disposition, String contentType) {
        String fromDisp = extractParam(FILENAME_PATTERN, disposition);
        if (fromDisp != null) return decodeRfc2231(fromDisp);
        String fromCt = extractParam(FILENAME_PATTERN, contentType);
        return fromCt != null ? decodeRfc2231(fromCt) : null;
    }

    private String decodeRfc2231(String raw) {
        if (raw.toUpperCase(Locale.ROOT).startsWith("UTF-8''")) {
            try {
                return java.net.URLDecoder.decode(raw.substring(7), StandardCharsets.UTF_8);
            } catch (Exception ignored) {
            }
        }
        return raw;
    }

    private String extractParam(Pattern p, String headerValue) {
        if (headerValue == null) return null;
        Matcher m = p.matcher(headerValue);
        return m.find() ? (m.group(1) != null ? m.group(1).trim() : m.group(2).trim()) : null;
    }

    private String extractAttr(Pattern p, String text) {
        Matcher m = p.matcher(text);
        if (m.find()) {
            for (int i = 1; i <= m.groupCount(); i++) if (m.group(i) != null) return m.group(i).trim();
        }
        return null;
    }

    private Integer extractIntAttr(Pattern p, String text) {
        Matcher m = p.matcher(text);
        if (m.find()) {
            try { return Integer.parseInt(m.group(1)); } catch (NumberFormatException ignored) {}
        }
        return null;
    }

    private String cleanMimeType(String contentType) {
        if (contentType == null || contentType.isBlank()) return "text/plain";
        int semi = contentType.indexOf(';');
        return (semi >= 0 ? contentType.substring(0, semi) : contentType).trim().toLowerCase(Locale.ROOT);
    }

    private String cleanCid(String cid) {
        return cid == null ? null : cid.replaceAll("[<>\\s]", "");
    }

    private String decodeHtmlEntities(String text) {
        return text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&#39;", "'").replace("&nbsp;", " ");
    }

    private String truncate(String s, int max) {
        return s.length() > max ? s.substring(0, max) + "..." : s;
    }
}
