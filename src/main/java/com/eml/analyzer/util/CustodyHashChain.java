package com.eml.analyzer.util;

import com.eml.analyzer.model.AuditChainStatus;
import com.eml.analyzer.model.ChainOfCustodyEvent;
import com.eml.analyzer.model.CustodyEventType;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Deterministic canonical serializer, SHA-256 event hash calculator, and tamper-evident sequence
 * verifier for {@link ChainOfCustodyEvent} records.
 *
 * <h2>Canonical Serialization Specification ({@code EML.FORENSICS.COC.V1})</h2>
 * <ul>
 *   <li>Encoding: strict {@code UTF-8}.</li>
 *   <li>Field order is fixed: {@code sequenceNumber}, {@code eventId}, {@code evidenceId}, {@code caseId},
 *       {@code eventType}, {@code timestampUtc}, {@code applicationVersion}, {@code previousEventHash},
 *       {@code description}, and lexicographically sorted {@code metadata} entries.</li>
 *   <li>{@code eventHash} itself is excluded from the canonical payload to prevent circular dependencies.</li>
 *   <li>Nullable strings are encoded unambiguously: {@code null} serializes as {@code null}, whereas any
 *       non-null string {@code s} serializes with its exact UTF-8 byte length prefix {@code s(<utf8Len>):<s>},
 *       preventing delimiter collisions and distinguishing {@code null}, {@code ""}, and {@code "null"}.</li>
 *   <li>Sequence {@code #1} must link to {@link #GENESIS_HASH} (64 ASCII zero hex characters) and have
 *       {@link CustodyEventType#EVIDENCE_ACQUIRED}.</li>
 * </ul>
 *
 * <p><b>Security Limitation:</b> A local SHA-256 hash chain is <i>tamper-evident</i>, not tamper-proof.
 * An adversary with write access to local storage could rewrite the entire file and recompute all hashes.
 */
public final class CustodyHashChain {

    public static final String CANONICAL_SCHEMA_HEADER = "EML.FORENSICS.COC.V1";
    public static final String GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

    private static final DateTimeFormatter UTC_MICROS_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z'").withZone(ZoneOffset.UTC);

    private CustodyHashChain() {
    }

    public record ChainEvaluation(
            AuditChainStatus status,
            int checkedCount,
            String headEventHash,
            Long failedSequenceNumber,
            String failedEventId,
            String detail
    ) {}

    public static String nowUtc() {
        return formatUtc(Instant.now());
    }

    public static String formatUtc(Instant instant) {
        Objects.requireNonNull(instant, "instant");
        return UTC_MICROS_FORMATTER.format(instant);
    }

    public static boolean isValidUtcTimestamp(String timestampUtc) {
        if (timestampUtc == null || !timestampUtc.endsWith("Z")) {
            return false;
        }
        try {
            Instant.parse(timestampUtc);
            return true;
        } catch (DateTimeParseException ex) {
            return false;
        }
    }

    public static boolean isValidSha256Hex(String candidate) {
        if (candidate == null || candidate.length() != 64) {
            return false;
        }
        for (int i = 0; i < 64; i++) {
            char c = candidate.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    /**
     * Builds a new immutable {@link ChainOfCustodyEvent} with deterministic canonical SHA-256 hash linking.
     */
    public static ChainOfCustodyEvent createEvent(
            long sequenceNumber,
            String previousEventHash,
            String evidenceId,
            String caseId,
            CustodyEventType eventType,
            Instant timestamp,
            String description,
            Map<String, String> metadata,
            String applicationVersion
    ) {
        if (sequenceNumber < 1L) {
            throw new IllegalArgumentException("Sequence number must be >= 1.");
        }
        if (!isValidSha256Hex(previousEventHash)) {
            throw new IllegalArgumentException("Previous event hash must be a 64-character hex SHA-256 value.");
        }
        if (sequenceNumber == 1L && !GENESIS_HASH.equalsIgnoreCase(previousEventHash)) {
            throw new IllegalArgumentException("Genesis event (sequence 1) must reference GENESIS_HASH.");
        }
        if (evidenceId == null || evidenceId.isBlank()) {
            throw new IllegalArgumentException("evidenceId is required.");
        }
        Objects.requireNonNull(eventType, "eventType");
        if (description == null || description.isBlank()) {
            throw new IllegalArgumentException("Event description is required.");
        }

        String eventId = UUID.randomUUID().toString();
        String normalizedPrevHash = previousEventHash.toLowerCase(Locale.ROOT);
        String tsUtc = formatUtc(timestamp != null ? timestamp : Instant.now());
        String appVer = (applicationVersion == null || applicationVersion.isBlank())
                ? ApplicationVersion.current()
                : applicationVersion.trim();
        Map<String, String> sortedMeta = sortMetadata(metadata);

        String canonical = canonicalizeFields(
                sequenceNumber,
                eventId,
                evidenceId,
                caseId,
                eventType.name(),
                tsUtc,
                appVer,
                normalizedPrevHash,
                description,
                sortedMeta
        );
        String eventHash = EmailHeaderUtils.sha256Hex(canonical.getBytes(StandardCharsets.UTF_8));

        return new ChainOfCustodyEvent(
                eventId,
                sequenceNumber,
                evidenceId,
                caseId,
                eventType,
                tsUtc,
                description,
                sortedMeta,
                normalizedPrevHash,
                eventHash,
                appVer
        );
    }

    /**
     * Produces the exact deterministic UTF-8 canonical string hashed to compute {@link ChainOfCustodyEvent#eventHash()}.
     */
    public static String canonicalize(ChainOfCustodyEvent event) {
        Objects.requireNonNull(event, "event");
        return canonicalizeFields(
                event.sequenceNumber(),
                event.eventId(),
                event.evidenceId(),
                event.caseId(),
                event.eventType() != null ? event.eventType().name() : null,
                event.timestampUtc(),
                event.applicationVersion(),
                event.previousEventHash(),
                event.description(),
                sortMetadata(event.metadata())
        );
    }

    /**
     * Recalculates the SHA-256 event hash over {@link #canonicalize(ChainOfCustodyEvent)} in UTF-8.
     */
    public static String calculateEventHash(ChainOfCustodyEvent event) {
        String canonical = canonicalize(event);
        return EmailHeaderUtils.sha256Hex(canonical.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Verifies an ordered sequence of {@link ChainOfCustodyEvent} records for structural integrity,
     * contiguous sequencing, genesis anchoring, previous-hash linkage, and per-event SHA-256 authenticity.
     */
    public static ChainEvaluation verifyChain(
            String expectedEvidenceId,
            List<ChainOfCustodyEvent> events,
            Long expectedMinEventCount,
            String expectedHeadHash
    ) {
        if (events == null || events.isEmpty()) {
            return new ChainEvaluation(
                    AuditChainStatus.AUDIT_CHAIN_INVALID,
                    0,
                    null,
                    1L,
                    null,
                    "Audit chain contains zero events (missing genesis acquisition event)."
            );
        }

        Set<String> seenEventIds = new HashSet<>();
        String expectedPrevHash = GENESIS_HASH;
        long expectedSequence = 1L;
        String lastHash = null;

        for (int i = 0; i < events.size(); i++) {
            ChainOfCustodyEvent ev = events.get(i);
            if (ev == null) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        expectedSequence,
                        null,
                        "Null event entry encountered at position " + (i + 1) + "."
                );
            }
            if (ev.eventId() == null || ev.eventId().isBlank()) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        ev.sequenceNumber(),
                        null,
                        "Missing eventId at position " + (i + 1) + "."
                );
            }
            if (!seenEventIds.add(ev.eventId())) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        ev.sequenceNumber(),
                        ev.eventId(),
                        "Duplicate eventId '" + ev.eventId() + "' detected at position " + (i + 1) + "."
                );
            }
            if (expectedEvidenceId != null && !expectedEvidenceId.equals(ev.evidenceId())) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        ev.sequenceNumber(),
                        ev.eventId(),
                        "Event evidenceId mismatch at sequence #" + expectedSequence
                                + " (expected '" + expectedEvidenceId + "', found '" + ev.evidenceId() + "')."
                );
            }
            if (ev.sequenceNumber() != expectedSequence) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        expectedSequence,
                        ev.eventId(),
                        "Event sequence discontinuity or reordering at position " + (i + 1)
                                + ": expected sequence #" + expectedSequence + " but found #" + ev.sequenceNumber() + "."
                );
            }
            if (i == 0 && ev.eventType() != CustodyEventType.EVIDENCE_ACQUIRED) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        0,
                        null,
                        1L,
                        ev.eventId(),
                        "Genesis event (#1) must have type EVIDENCE_ACQUIRED, found " + ev.eventType() + "."
                );
            }
            if (ev.eventType() == null || ev.description() == null || ev.description().isBlank()) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        expectedSequence,
                        ev.eventId(),
                        "Missing required eventType or description at sequence #" + expectedSequence + "."
                );
            }
            if (!isValidUtcTimestamp(ev.timestampUtc())) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        expectedSequence,
                        ev.eventId(),
                        "Invalid or non-UTC timestamp '" + ev.timestampUtc() + "' at sequence #" + expectedSequence + "."
                );
            }
            if (!isValidSha256Hex(ev.previousEventHash()) || !isValidSha256Hex(ev.eventHash())) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        expectedSequence,
                        ev.eventId(),
                        "Malformed SHA-256 hash format at sequence #" + expectedSequence + "."
                );
            }

            String actualPrev = ev.previousEventHash().toLowerCase(Locale.ROOT);
            if (!expectedPrevHash.equals(actualPrev)) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        expectedSequence,
                        ev.eventId(),
                        "Broken previousEventHash link at sequence #" + expectedSequence
                                + " (expected " + expectedPrevHash + ", found " + actualPrev + ")."
                );
            }

            String recalculated = calculateEventHash(ev);
            String storedLower = ev.eventHash().toLowerCase(Locale.ROOT);
            boolean hashMatch = MessageDigest.isEqual(
                    recalculated.getBytes(StandardCharsets.US_ASCII),
                    storedLower.getBytes(StandardCharsets.US_ASCII)
            );
            if (!hashMatch) {
                return new ChainEvaluation(
                        AuditChainStatus.AUDIT_CHAIN_INVALID,
                        i,
                        lastHash,
                        expectedSequence,
                        ev.eventId(),
                        "Event SHA-256 mismatch at sequence #" + expectedSequence
                                + " (stored " + storedLower + " != recalculated " + recalculated + "; event content modified)."
                );
            }

            lastHash = storedLower;
            expectedPrevHash = storedLower;
            expectedSequence++;
        }

        if (expectedMinEventCount != null && events.size() < expectedMinEventCount.longValue()) {
            return new ChainEvaluation(
                    AuditChainStatus.AUDIT_CHAIN_INVALID,
                    events.size(),
                    lastHash,
                    (long) (events.size() + 1),
                    events.get(events.size() - 1).eventId(),
                    "Audit chain tail truncation detected: expected at least " + expectedMinEventCount
                            + " events, but only " + events.size() + " present."
            );
        }

        if (expectedHeadHash != null && !expectedHeadHash.isBlank()
                && !expectedHeadHash.equalsIgnoreCase(lastHash)) {
            return new ChainEvaluation(
                    AuditChainStatus.AUDIT_CHAIN_INVALID,
                    events.size(),
                    lastHash,
                    (long) events.size(),
                    events.get(events.size() - 1).eventId(),
                    "Audit chain head hash mismatch against committed metadata anchor (expected "
                            + expectedHeadHash.toLowerCase(Locale.ROOT) + ", found " + lastHash + ")."
            );
        }

        return new ChainEvaluation(
                AuditChainStatus.AUDIT_CHAIN_VALID,
                events.size(),
                lastHash,
                null,
                null,
                "Verified all " + events.size() + " Chain of Custody events from genesis anchor through head hash " + lastHash + "."
        );
    }

    public static ChainEvaluation verifyChain(String expectedEvidenceId, List<ChainOfCustodyEvent> events) {
        return verifyChain(expectedEvidenceId, events, null, null);
    }

    private static Map<String, String> sortMetadata(Map<String, String> metadata) {
        if (metadata == null || metadata.isEmpty()) {
            return Map.of();
        }
        TreeMap<String, String> sorted = new TreeMap<>();
        for (Map.Entry<String, String> entry : metadata.entrySet()) {
            if (entry.getKey() != null) {
                sorted.put(entry.getKey(), entry.getValue());
            }
        }
        return Map.copyOf(sorted);
    }

    private static String canonicalizeFields(
            long sequenceNumber,
            String eventId,
            String evidenceId,
            String caseId,
            String eventType,
            String timestampUtc,
            String applicationVersion,
            String previousEventHash,
            String description,
            Map<String, String> sortedMetadata
    ) {
        StringBuilder sb = new StringBuilder(384);
        sb.append(CANONICAL_SCHEMA_HEADER).append('\n');
        sb.append("seq=").append(sequenceNumber).append('\n');
        sb.append("eventId=").append(encodeNullableString(eventId)).append('\n');
        sb.append("evidenceId=").append(encodeNullableString(evidenceId)).append('\n');
        sb.append("caseId=").append(encodeNullableString(caseId)).append('\n');
        sb.append("eventType=").append(encodeNullableString(eventType)).append('\n');
        sb.append("timestampUtc=").append(encodeNullableString(timestampUtc)).append('\n');
        sb.append("appVersion=").append(encodeNullableString(applicationVersion)).append('\n');
        sb.append("prevHash=").append(encodeNullableString(
                previousEventHash != null ? previousEventHash.toLowerCase(Locale.ROOT) : null)).append('\n');
        sb.append("description=").append(encodeNullableString(description)).append('\n');

        TreeMap<String, String> ordered = new TreeMap<>();
        if (sortedMetadata != null) {
            for (Map.Entry<String, String> entry : sortedMetadata.entrySet()) {
                if (entry.getKey() != null) {
                    ordered.put(entry.getKey(), entry.getValue());
                }
            }
        }
        sb.append("metaCount=").append(ordered.size()).append('\n');
        int idx = 0;
        for (Map.Entry<String, String> entry : ordered.entrySet()) {
            sb.append("meta[").append(idx++).append("]=")
                    .append(encodeNullableString(entry.getKey()))
                    .append("->")
                    .append(encodeNullableString(entry.getValue()))
                    .append('\n');
        }
        return sb.toString();
    }

    private static String encodeNullableString(String value) {
        if (value == null) {
            return "null";
        }
        int utf8ByteLen = value.getBytes(StandardCharsets.UTF_8).length;
        return "s(" + utf8ByteLen + "):" + value;
    }
}
