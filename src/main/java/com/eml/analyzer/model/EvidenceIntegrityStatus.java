package com.eml.analyzer.model;

/**
 * Explicit verification status of preserved original evidence bytes against the acquisition SHA-256 hash.
 * Independent of audit-chain integrity and threat-scoring assessment.
 */
public enum EvidenceIntegrityStatus {
    INTEGRITY_VERIFIED,
    INTEGRITY_MISMATCH,
    EVIDENCE_MISSING,
    VERIFICATION_ERROR,
    NOT_VERIFIED
}
