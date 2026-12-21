package com.eml.analyzer.security;

import com.eml.analyzer.model.OriginalArtifact;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * Validates untrusted file uploads and raw email payloads before parsing:
 * - Never trusts client-supplied Content-Type or filename extensions.
 * - Enforces hard byte limits on streaming InputStreams before heap String allocation.
 * - Rejects binary non-email formats (PE/MZ, ELF, Mach-O, ZIP/JAR/DOCX, RAR, 7z, GZIP, PDF, PNG/JPEG/GIF/WebP, OLE2 .msg, SQLite).
 * - Rejects NUL bytes and binary control-byte floods in the header block.
 * - Verifies presence of RFC 5322 header structure.
 */
@Component
public class UploadSecurityValidator {

    public static final int MAX_SINGLE_FILE_BYTES = 25 * 1024 * 1024; // 25 MB
    public static final int MAX_RAW_TEXT_BYTES = 25 * 1024 * 1024;    // 25 MB
    public static final int MAX_BATCH_FILES = 25;
    public static final long MAX_BATCH_TOTAL_BYTES = 75L * 1024L * 1024L;

    private static final Pattern RFC5322_HEADER_START = Pattern.compile(
            "(?m)^(?:From \\S+.*\\R)?[A-Za-z0-9_-]{2,64}[ \\t]*:\\s*.*$"
    );

    public record ValidatedUpload(
            String safeFilename,
            String content,
            int sizeBytes,
            OriginalArtifact originalArtifact
    ) {}

    public ValidatedUpload validateAndReadFile(MultipartFile file, String fallbackName) throws IOException {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("Uploaded .eml file is empty.");
        }
        if (file.getSize() > MAX_SINGLE_FILE_BYTES) {
            throw new IllegalArgumentException("Uploaded file exceeds the 25 MB maximum size limit.");
        }

        byte[] rawBytes;
        try (InputStream in = file.getInputStream()) {
            rawBytes = readBounded(in, MAX_SINGLE_FILE_BYTES);
        }
        if (rawBytes.length == 0) {
            throw new IllegalArgumentException("Uploaded .eml file is empty.");
        }

        // 1. Validate magic bytes and header control-byte hygiene directly on raw untouched bytes
        rejectDisallowedBinaryMagic(rawBytes);
        rejectBinaryHeaderGarbage(rawBytes);

        // 2. Seal original bytes & compute SHA-256 BEFORE any charset decoding or normalization
        String safeName = FilenameSanitizer.sanitizeDownloadName(file.getOriginalFilename(), fallbackName);
        OriginalArtifact artifact = OriginalArtifact.fromUploadedBytes(rawBytes, safeName, file.getContentType());

        // 3. Decode derived text strictly for RFC 5322 structural validation & downstream parsing
        String derivedContent = artifact.decodeDerivedTextForParsing();
        validateRfc5322Structure(derivedContent);

        return new ValidatedUpload(safeName, derivedContent, artifact.byteLength(), artifact);
    }

    public String validateRawText(String rawText) {
        if (rawText == null || rawText.isBlank()) {
            throw new IllegalArgumentException("Raw headers or .eml text cannot be empty.");
        }
        if (rawText.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Null bytes are not permitted in email input.");
        }
        // Fast char upper-bound check followed by exact UTF-8 byte check
        if (rawText.length() > MAX_RAW_TEXT_BYTES
                || rawText.getBytes(StandardCharsets.UTF_8).length > MAX_RAW_TEXT_BYTES) {
            throw new IllegalArgumentException("Raw email payload exceeds the 25 MB maximum size limit.");
        }
        byte[] prefixBytes = rawText.substring(0, Math.min(rawText.length(), 64)).getBytes(StandardCharsets.UTF_8);
        rejectDisallowedBinaryMagic(prefixBytes);
        validateRfc5322Structure(rawText);
        return rawText;
    }

    private static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(8192);
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) {
                throw new IllegalArgumentException("Uploaded file exceeds the 25 MB maximum size limit.");
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static void rejectDisallowedBinaryMagic(byte[] b) {
        if (b.length < 2) return;
        int b0 = b[0] & 0xFF;
        int b1 = b[1] & 0xFF;
        int b2 = b.length > 2 ? (b[2] & 0xFF) : -1;
        int b3 = b.length > 3 ? (b[3] & 0xFF) : -1;

        // Windows PE/MZ executable
        if (b0 == 'M' && b1 == 'Z') {
            throw new IllegalArgumentException("Rejected binary executable upload (PE/MZ magic header detected).");
        }
        // Linux ELF binary
        if (b0 == 0x7F && b1 == 'E' && b2 == 'L' && b3 == 'F') {
            throw new IllegalArgumentException("Rejected binary executable upload (ELF magic header detected).");
        }
        // Mach-O binaries
        if ((b0 == 0xFE && b1 == 0xED && b2 == 0xFA && (b3 == 0xCE || b3 == 0xCF))
                || ((b0 == 0xCE || b0 == 0xCF) && b1 == 0xFA && b2 == 0xED && b3 == 0xFE)) {
            throw new IllegalArgumentException("Rejected binary executable upload (Mach-O magic header detected).");
        }
        // ZIP / JAR / Office OpenXML
        if (b0 == 'P' && b1 == 'K' && (b2 == 0x03 || b2 == 0x05 || b2 == 0x07)) {
            throw new IllegalArgumentException("Rejected binary archive upload (ZIP/PK container detected instead of RFC 5322 .eml).");
        }
        // RAR
        if (b0 == 'R' && b1 == 'a' && b2 == 'r' && b3 == '!') {
            throw new IllegalArgumentException("Rejected binary archive upload (RAR container detected).");
        }
        // 7z
        if (b.length >= 6 && b0 == '7' && b1 == 'z' && b2 == 0xBC && b3 == 0xAF) {
            throw new IllegalArgumentException("Rejected binary archive upload (7z container detected).");
        }
        // GZIP
        if (b0 == 0x1F && b1 == 0x8B) {
            throw new IllegalArgumentException("Rejected compressed GZIP binary upload; provide uncompressed RFC 5322 .eml.");
        }
        // PDF
        if (b.length >= 5 && b0 == '%' && b1 == 'P' && b2 == 'D' && b3 == 'F' && b[4] == '-') {
            throw new IllegalArgumentException("Rejected PDF document upload; expected RFC 5322 .eml email file.");
        }
        // PNG / JPEG / GIF / WebP
        if ((b0 == 0x89 && b1 == 'P' && b2 == 'N' && b3 == 'G')
                || (b0 == 0xFF && b1 == 0xD8 && b2 == 0xFF)
                || (b0 == 'G' && b1 == 'I' && b2 == 'F' && b3 == '8')
                || (b.length >= 12 && b0 == 'R' && b1 == 'I' && b2 == 'F' && b3 == 'F'
                && b[8] == 'W' && b[9] == 'E' && b[10] == 'B' && b[11] == 'P')) {
            throw new IllegalArgumentException("Rejected standalone image file upload; expected RFC 5322 .eml email file.");
        }
        // OLE2 Compound Document (Outlook binary .msg)
        if (b.length >= 8 && b0 == 0xD0 && b1 == 0xCF && b2 == 0x11 && b3 == 0xE0) {
            throw new IllegalArgumentException("Binary Outlook .msg (OLE2) format is not directly supported; export as RFC 5322 .eml text first.");
        }
        // SQLite
        if (b.length >= 16 && new String(b, 0, 15, StandardCharsets.US_ASCII).equals("SQLite format 3")) {
            throw new IllegalArgumentException("Rejected binary database file upload.");
        }
    }

    private static void rejectBinaryHeaderGarbage(byte[] b) {
        int inspectLen = Math.min(b.length, 8192);
        // Stop at end of RFC 5322 header section (\r\n\r\n or \n\n) if reached earlier
        int headerEnd = inspectLen;
        for (int i = 0; i < inspectLen - 1; i++) {
            if (b[i] == '\n' && b[i + 1] == '\n') {
                headerEnd = i;
                break;
            }
            if (i < inspectLen - 3 && b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') {
                headerEnd = i;
                break;
            }
        }

        int suspiciousControlCount = 0;
        for (int i = 0; i < headerEnd; i++) {
            int v = b[i] & 0xFF;
            if (v == 0x00) {
                throw new IllegalArgumentException("Rejected binary input containing NUL (0x00) bytes.");
            }
            if (v < 0x20 && v != '\t' && v != '\n' && v != '\r') {
                suspiciousControlCount++;
            }
        }
        if (headerEnd > 0 && suspiciousControlCount > Math.max(4, headerEnd / 20)) {
            throw new IllegalArgumentException("Rejected non-text binary file masquerading as .eml.");
        }
    }

    private static void validateRfc5322Structure(String content) {
        String sample = content.length() > 16384 ? content.substring(0, 16384) : content;
        String trimmed = sample.replace("\uFEFF", "").stripLeading();
        if (!RFC5322_HEADER_START.matcher(trimmed).find()) {
            throw new IllegalArgumentException("Input does not contain valid RFC 5322 email headers.");
        }
    }
}
