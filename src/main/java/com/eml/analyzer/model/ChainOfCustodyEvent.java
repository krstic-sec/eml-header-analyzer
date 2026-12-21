package com.eml.analyzer.model;

import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

/**
 * Immutable, append-only Chain of Custody audit event linked via deterministic SHA-256 hash chaining.
 *
 * <p>{@code metadata} is normalized to an unmodifiable lexicographically sorted map so field iteration
 * order is invariant across serialization, deserialization, and canonical hash calculation.
 */
public record ChainOfCustodyEvent(
        String eventId,
        long sequenceNumber,
        String evidenceId,
        String caseId,
        CustodyEventType eventType,
        String timestampUtc,
        String description,
        Map<String, String> metadata,
        String previousEventHash,
        String eventHash,
        String applicationVersion
) {
    public ChainOfCustodyEvent {
        if (metadata == null || metadata.isEmpty()) {
            metadata = Map.of();
        } else {
            TreeMap<String, String> sorted = new TreeMap<>();
            for (Map.Entry<String, String> entry : metadata.entrySet()) {
                if (entry.getKey() != null) {
                    sorted.put(entry.getKey(), entry.getValue());
                }
            }
            metadata = Collections.unmodifiableMap(sorted);
        }
    }
}
