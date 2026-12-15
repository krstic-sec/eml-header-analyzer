package com.eml.analyzer.model;

import java.util.List;

/**
 * Independent cryptographic DKIM signature verification result,
 * explicitly separated from DNS key existence and MTA-reported Authentication-Results.
 */
public record DkimVerificationResult(
        String selector,
        String domain,
        String algorithm,
        String canonicalization,
        List<String> signedHeaders,
        boolean dnsKeyFound,
        boolean bodyHashVerified,
        boolean signatureVerified,
        String status,
        String detail,
        String limitationNote
) {}
