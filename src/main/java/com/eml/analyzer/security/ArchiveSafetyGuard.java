package com.eml.analyzer.security;

import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipInputStream;

/**
 * Hardened static archive inspector with strict resource caps against ZIP bombs:
 * - Max uncompressed extraction: 10 MB
 * - Max compression ratio: 100:1 (above 64 KB compressed threshold)
 * - Max entry count: 500 files
 * - Max nesting depth: 3 levels
 * - Max inspection time: 3,000 ms
 */
@Component
public class ArchiveSafetyGuard {

    public static final long MAX_UNCOMPRESSED_BYTES = 10L * 1024L * 1024L;
    public static final int MAX_ENTRY_COUNT = 500;
    public static final int MAX_NESTING_DEPTH = 3;
    public static final double MAX_COMPRESSION_RATIO = 100.0;
    public static final long MAX_INSPECTION_TIME_MS = 3_000L;

    public record ArchiveInspectionResult(
            boolean encrypted,
            boolean zipBomb,
            boolean depthExceeded,
            boolean malformed,
            long totalUncompressedRead,
            int entryCount,
            String reason
    ) {}

    public ArchiveInspectionResult inspectZipSafely(byte[] zipBytes) {
        if (zipBytes == null || zipBytes.length < 4) {
            return new ArchiveInspectionResult(false, false, false, false, 0, 0, null);
        }
        long deadlineMs = System.currentTimeMillis() + MAX_INSPECTION_TIME_MS;
        long[] totalRead = new long[]{0L};
        int[] totalEntries = new int[]{0};
        return inspectRecursive(zipBytes, 0, deadlineMs, totalRead, totalEntries);
    }

    private ArchiveInspectionResult inspectRecursive(
            byte[] zipBytes,
            int depth,
            long deadlineMs,
            long[] totalRead,
            int[] totalEntries
    ) {
        if (depth > MAX_NESTING_DEPTH) {
            return new ArchiveInspectionResult(false, true, true, false, totalRead[0], totalEntries[0],
                    "Archive nesting depth exceeded limit (" + MAX_NESTING_DEPTH + ")");
        }

        boolean encrypted = hasZipEncryptionFlag(zipBytes);
        byte[] buffer = new byte[8192];

        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (System.currentTimeMillis() > deadlineMs) {
                    return new ArchiveInspectionResult(encrypted, true, false, false, totalRead[0], totalEntries[0],
                            "Archive inspection time budget exceeded (" + MAX_INSPECTION_TIME_MS + " ms)");
                }
                totalEntries[0]++;
                if (totalEntries[0] > MAX_ENTRY_COUNT) {
                    return new ArchiveInspectionResult(encrypted, true, false, false, totalRead[0], totalEntries[0],
                            "Archive entry count exceeded limit (" + MAX_ENTRY_COUNT + ")");
                }
                if (entry.getSize() > MAX_UNCOMPRESSED_BYTES) {
                    return new ArchiveInspectionResult(encrypted, true, false, false, totalRead[0], totalEntries[0],
                            "Declared entry size exceeds 10 MB safety limit");
                }

                String entryName = entry.getName() != null ? entry.getName().toLowerCase(Locale.ROOT) : "";
                boolean nestedArchive = entryName.endsWith(".zip") || entryName.endsWith(".jar");
                ByteArrayOutputStream nestedCapture = nestedArchive ? new ByteArrayOutputStream() : null;

                long entryRead = 0;
                int n;
                while ((n = zis.read(buffer)) != -1) {
                    entryRead += n;
                    totalRead[0] += n;
                    if (totalRead[0] > MAX_UNCOMPRESSED_BYTES) {
                        return new ArchiveInspectionResult(encrypted, true, false, false, totalRead[0], totalEntries[0],
                                "Uncompressed stream exceeded 10 MB safety limit");
                    }
                    if (nestedCapture != null && nestedCapture.size() < 2 * 1024 * 1024) {
                        nestedCapture.write(buffer, 0, n);
                    }
                }

                // Compression ratio check (only when decompressed size > 256 KB to avoid small-file false positives)
                long compressedSize = entry.getCompressedSize();
                if (entryRead > 256 * 1024 && compressedSize > 0) {
                    double ratio = (double) entryRead / (double) compressedSize;
                    if (ratio > MAX_COMPRESSION_RATIO) {
                        return new ArchiveInspectionResult(encrypted, true, false, false, totalRead[0], totalEntries[0],
                                String.format(Locale.US, "Excessive compression ratio (%.1f:1 > %.0f:1)", ratio, MAX_COMPRESSION_RATIO));
                    }
                }

                if (nestedCapture != null && nestedCapture.size() >= 4) {
                    ArchiveInspectionResult nested = inspectRecursive(
                            nestedCapture.toByteArray(), depth + 1, deadlineMs, totalRead, totalEntries);
                    if (nested.zipBomb() || nested.depthExceeded()) {
                        return nested;
                    }
                    if (nested.encrypted()) {
                        encrypted = true;
                    }
                }

                zis.closeEntry();
            }
        } catch (ZipException ze) {
            String msg = ze.getMessage() != null ? ze.getMessage().toLowerCase(Locale.ROOT) : "";
            if (msg.contains("encrypted")) {
                encrypted = true;
            } else {
                return new ArchiveInspectionResult(encrypted, false, false, true, totalRead[0], totalEntries[0],
                        "Malformed ZIP archive: " + ze.getMessage());
            }
        } catch (Exception e) {
            return new ArchiveInspectionResult(encrypted, false, false, true, totalRead[0], totalEntries[0],
                    "Archive read error: " + e.getClass().getSimpleName());
        }

        return new ArchiveInspectionResult(encrypted, false, false, false, totalRead[0], totalEntries[0], null);
    }

    private boolean hasZipEncryptionFlag(byte[] bytes) {
        for (int i = 0; i <= bytes.length - 8; i++) {
            if (bytes[i] == 0x50 && bytes[i + 1] == 0x4B && bytes[i + 2] == 0x03 && bytes[i + 3] == 0x04) {
                int gpFlag = (bytes[i + 6] & 0xFF) | ((bytes[i + 7] & 0xFF) << 8);
                if ((gpFlag & 0x0001) != 0) {
                    return true;
                }
            }
        }
        return false;
    }
}
