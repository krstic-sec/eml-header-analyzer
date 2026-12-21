package com.eml.analyzer.service;

/**
 * Thrown when a requested Evidence ID does not exist in local persistent custody storage.
 */
public class EvidenceNotFoundException extends RuntimeException {

    public EvidenceNotFoundException(String evidenceId) {
        super("Evidence record not found: " + evidenceId);
    }
}
