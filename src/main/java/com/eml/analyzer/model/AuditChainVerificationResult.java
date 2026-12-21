package com.eml.analyzer.model;

/**
 * Structured result of verifying an evidence item's SHA-256 hash-linked Chain of Custody history.
 * Kept strictly separate from original evidence byte-integrity verification.
 */
public record AuditChainVerificationResult(
        String evidenceId,
        AuditChainStatus status,
        int totalEventsChecked,
        String genesisHash,
        String headEventHash,
        Long failedSequenceNumber,
        String failedEventId,
        String verifiedAtUtc,
        String detail,
        String recordedAuditEventId
) {}
