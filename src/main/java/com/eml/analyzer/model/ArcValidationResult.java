package com.eml.analyzer.model;

import java.util.List;

/**
 * RFC 8617 Authenticated Received Chain (ARC) inspection and verification result.
 * Explicitly reports {@code verificationLevel} and {@code cryptographicallyVerified} so a parsed
 * header chain is never misrepresented as cryptographically verified.
 */
public record ArcValidationResult(
        boolean present,
        int instanceCount,
        String chainValidationStatus,
        List<String> sealStatuses,
        String note,
        String verificationLevel,
        boolean cryptographicallyVerified
) {
    public ArcValidationResult(
            boolean present,
            int instanceCount,
            String chainValidationStatus,
            List<String> sealStatuses,
            String note
    ) {
        this(
                present,
                instanceCount,
                chainValidationStatus,
                sealStatuses,
                note,
                present ? "PARSED_ONLY_UNVERIFIED" : "NOT_APPLICABLE",
                false
        );
    }
}
