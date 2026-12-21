package com.eml.analyzer.model;

import com.eml.analyzer.util.EmailHeaderUtils;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Immutable forensic evidence envelope representing the original, unmodified email artifact bytes.
 *
 * <p>Forensic integrity guarantees:
 * <ul>
 *   <li>Defensive copies of {@code rawBytes} are taken on construction and on every {@link #rawBytes()} access,
 *       preventing in-place mutation of evidence during parsing, normalization, sanitization, or redaction.</li>
 *   <li>{@link #sha256()} is calculated directly over the exact original {@code byte[]} stream <b>before</b>
 *       any character-set decoding, BOM removal, CRLF normalization, header unfolding, or MIME decoding.</li>
 *   <li>For {@link AcquisitionMethod#RAW_EMAIL_INPUT}, the byte representation hashed and preserved is explicitly
 *       defined as the exact {@code UTF-8} code-unit byte sequence ({@link #BYTE_REPRESENTATION_UTF8_TEXT}) of the
 *       received input text prior to any BOM stripping, line-ending normalization, or header unfolding.</li>
 *   <li>{@link #decodeDerivedTextForParsing()} produces a separate derived {@link String} for RFC 5322 parsing
 *       using strict UTF-8 decoding with lossless ISO-8859-1 fallback for legacy 8-bit messages so single-byte
 *       octets are not corrupted into {@code U+FFFD} replacement characters.</li>
 * </ul>
 */
public final class OriginalArtifact {

    public static final String BYTE_REPRESENTATION_RAW_OCTETS = "RAW_OCTET_STREAM";
    public static final String BYTE_REPRESENTATION_UTF8_TEXT = "UTF-8_TEXT_BYTES";

    private static final Pattern SAFE_CONTENT_TYPE_PATTERN = Pattern.compile(
            "^[A-Za-z0-9!#$&^_.+-]{1,64}/[A-Za-z0-9!#$&^_.+-]{1,64}(?:\\s*;\\s*[A-Za-z0-9._-]+=[A-Za-z0-9._\"-]+){0,4}$"
    );

    private final byte[] rawBytes;
    private final String sha256;
    private final String sourceName;
    private final boolean uploadedFile;
    private final AcquisitionMethod acquisitionMethod;
    private final String byteRepresentation;
    private final String originalContentType;

    private OriginalArtifact(
            byte[] rawBytes,
            String sourceName,
            boolean uploadedFile,
            AcquisitionMethod acquisitionMethod,
            String byteRepresentation,
            String originalContentType
    ) {
        Objects.requireNonNull(rawBytes, "rawBytes");
        if (rawBytes.length == 0) {
            throw new IllegalArgumentException("Original artifact bytes cannot be empty.");
        }
        this.rawBytes = Arrays.copyOf(rawBytes, rawBytes.length);
        this.sha256 = EmailHeaderUtils.sha256Hex(this.rawBytes);
        this.sourceName = (sourceName == null || sourceName.isBlank()) ? "raw-headers.eml" : sourceName;
        this.uploadedFile = uploadedFile;
        this.acquisitionMethod = Objects.requireNonNull(acquisitionMethod, "acquisitionMethod");
        this.byteRepresentation = Objects.requireNonNull(byteRepresentation, "byteRepresentation");
        this.originalContentType = sanitizeContentType(originalContentType);
    }

    /**
     * Wraps exact wire bytes from an uploaded {@code .eml} file prior to any character decoding.
     */
    public static OriginalArtifact fromUploadedBytes(byte[] uploadedBytes, String sourceName) {
        return fromUploadedBytes(uploadedBytes, sourceName, null);
    }

    /**
     * Wraps exact wire bytes from an uploaded {@code .eml} file together with its optional declared content type.
     */
    public static OriginalArtifact fromUploadedBytes(byte[] uploadedBytes, String sourceName, String declaredContentType) {
        if (uploadedBytes == null || uploadedBytes.length == 0) {
            throw new IllegalArgumentException("Uploaded .eml file is empty.");
        }
        return new OriginalArtifact(
                uploadedBytes,
                sourceName,
                true,
                AcquisitionMethod.FILE_UPLOAD,
                BYTE_REPRESENTATION_RAW_OCTETS,
                declaredContentType
        );
    }

    /**
     * Wraps raw pasted header/email text submitted via JSON API using explicit {@code UTF-8} byte representation
     * prior to any BOM removal, line-ending normalization, or RFC 5322 header unfolding.
     */
    public static OriginalArtifact fromRawText(String rawText, String sourceName) {
        if (rawText == null || rawText.isBlank()) {
            throw new IllegalArgumentException("Input headers or .eml content cannot be empty.");
        }
        return new OriginalArtifact(
                rawText.getBytes(StandardCharsets.UTF_8),
                sourceName,
                false,
                AcquisitionMethod.RAW_EMAIL_INPUT,
                BYTE_REPRESENTATION_UTF8_TEXT,
                "text/plain; charset=UTF-8"
        );
    }

    private static String sanitizeContentType(String ct) {
        if (ct == null || ct.isBlank()) {
            return null;
        }
        String trimmed = ct.trim();
        if (trimmed.length() > 128 || !SAFE_CONTENT_TYPE_PATTERN.matcher(trimmed).matches()) {
            return null;
        }
        return trimmed;
    }

    /**
     * Returns a fresh defensive copy of the untouched original artifact bytes.
     */
    public byte[] rawBytes() {
        return Arrays.copyOf(rawBytes, rawBytes.length);
    }

    public int byteLength() {
        return rawBytes.length;
    }

    /**
     * Cryptographic SHA-256 hex digest computed over the exact original {@code byte[]} evidence.
     */
    public String sha256() {
        return sha256;
    }

    public String sourceName() {
        return sourceName;
    }

    public boolean uploadedFile() {
        return uploadedFile;
    }

    public AcquisitionMethod acquisitionMethod() {
        return acquisitionMethod;
    }

    public String byteRepresentation() {
        return byteRepresentation;
    }

    public String originalContentType() {
        return originalContentType;
    }

    /**
     * Produces a derived {@link String} representation strictly for downstream RFC 5322 / MIME parsing,
     * leaving the original {@code byte[]} evidence untouched.
     */
    public String decodeDerivedTextForParsing() {
        int offset = (rawBytes.length >= 3
                && (rawBytes[0] & 0xFF) == 0xEF
                && (rawBytes[1] & 0xFF) == 0xBB
                && (rawBytes[2] & 0xFF) == 0xBF) ? 3 : 0;
        int len = rawBytes.length - offset;
        CharsetDecoder utf8Strict = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return utf8Strict.decode(ByteBuffer.wrap(rawBytes, offset, len)).toString();
        } catch (CharacterCodingException e) {
            // Legacy 8-bit non-UTF-8 email (e.g., ISO-8859-1 / Windows-1252): preserve 1:1 byte-to-char mapping
            return new String(rawBytes, offset, len, StandardCharsets.ISO_8859_1);
        }
    }
}
