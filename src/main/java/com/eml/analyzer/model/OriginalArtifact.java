package com.eml.analyzer.model;

import com.eml.analyzer.util.EmailHeaderUtils;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * Immutable forensic evidence envelope representing the original, unmodified email artifact bytes.
 *
 * <p>Forensic integrity guarantees:
 * <ul>
 *   <li>Defensive copies of {@code rawBytes} are taken on construction and on every {@link #rawBytes()} access,
 *       preventing in-place mutation of evidence during parsing, normalization, sanitization, or redaction.</li>
 *   <li>{@link #sha256()} is calculated directly over the exact original {@code byte[]} stream <b>before</b>
 *       any character-set decoding, BOM removal, CRLF normalization, header unfolding, or MIME decoding.</li>
 *   <li>{@link #decodeDerivedTextForParsing()} produces a separate derived {@link String} for RFC 5322 parsing
 *       using strict UTF-8 decoding with lossless ISO-8859-1 fallback for legacy 8-bit messages so single-byte
 *       octets are not corrupted into {@code U+FFFD} replacement characters.</li>
 * </ul>
 */
public final class OriginalArtifact {

    private final byte[] rawBytes;
    private final String sha256;
    private final String sourceName;
    private final boolean uploadedFile;

    private OriginalArtifact(byte[] rawBytes, String sourceName, boolean uploadedFile) {
        Objects.requireNonNull(rawBytes, "rawBytes");
        if (rawBytes.length == 0) {
            throw new IllegalArgumentException("Original artifact bytes cannot be empty.");
        }
        this.rawBytes = Arrays.copyOf(rawBytes, rawBytes.length);
        this.sha256 = EmailHeaderUtils.sha256Hex(this.rawBytes);
        this.sourceName = (sourceName == null || sourceName.isBlank()) ? "raw-headers.eml" : sourceName;
        this.uploadedFile = uploadedFile;
    }

    /**
     * Wraps exact wire bytes from an uploaded {@code .eml} file prior to any character decoding.
     */
    public static OriginalArtifact fromUploadedBytes(byte[] uploadedBytes, String sourceName) {
        if (uploadedBytes == null || uploadedBytes.length == 0) {
            throw new IllegalArgumentException("Uploaded .eml file is empty.");
        }
        return new OriginalArtifact(uploadedBytes, sourceName, true);
    }

    /**
     * Wraps raw pasted header/email text submitted via JSON API (already UTF-8 decoded at transport boundary).
     */
    public static OriginalArtifact fromRawText(String rawText, String sourceName) {
        if (rawText == null || rawText.isBlank()) {
            throw new IllegalArgumentException("Input headers or .eml content cannot be empty.");
        }
        return new OriginalArtifact(rawText.getBytes(StandardCharsets.UTF_8), sourceName, false);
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
