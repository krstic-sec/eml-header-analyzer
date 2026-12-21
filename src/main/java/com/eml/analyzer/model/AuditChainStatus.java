package com.eml.analyzer.model;

/**
 * Explicit verification status of the SHA-256 hash-linked Chain of Custody event log.
 * Independent of original evidence byte integrity and threat-scoring assessment.
 */
public enum AuditChainStatus {
    AUDIT_CHAIN_VALID,
    AUDIT_CHAIN_INVALID,
    AUDIT_CHAIN_UNAVAILABLE,
    NOT_VERIFIED
}
