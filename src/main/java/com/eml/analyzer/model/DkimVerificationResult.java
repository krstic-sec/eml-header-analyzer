package com.eml.analyzer.model;

import java.util.List;

/**
 * Independent cryptographic DKIM signature verification result (RFC 6376 / RFC 8301 / RFC 8463),
 * explicitly distinguishing:
 * - {@code VERIFIED}: cryptographic signature and body hash verified against valid DNS public key
 * - {@code SIGNATURE_FAILED}: valid DNS public key and matching body hash, but cryptographic signature failed
 * - {@code BODY_HASH_MISMATCH}: canonicalized body hash does not match {@code bh=} tag
 * - {@code MALFORMED_SIGNATURE}: missing/invalid required tags ({@code v=1}, {@code d=}, {@code s=}, {@code b=}, {@code bh=}, {@code h=}, {@code From} omitted from {@code h=}, invalid {@code c=} or {@code l=})
 * - {@code UNSUPPORTED_ALGORITHM}: unsupported signing/hashing algorithm in {@code a=}
 * - {@code KEY_REVOKED}: DNS record exists with explicitly empty {@code p=} tag
 * - {@code KEY_NOT_FOUND}: DNS query succeeded, no DKIM TXT record exists at {@code <selector>._domainkey.<domain>}
 * - {@code INVALID_PUBLIC_KEY}: DNS TXT record has malformed {@code v=}, {@code k=} mismatch, or unparseable/corrupt {@code p=} key bytes
 * - {@code VERIFICATION_INCOMPLETE}: cryptographic check could not be completed (air-gapped mode or DNS lookup failure/timeout)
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
        String limitationNote,
        Integer declaredBodyLength,
        Integer canonicalBodyLength,
        int unsignedTrailingBytes,
        Integer keyBits
) {
    public DkimVerificationResult(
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
    ) {
        this(
                selector, domain, algorithm, canonicalization, signedHeaders,
                dnsKeyFound, bodyHashVerified, signatureVerified, status, detail, limitationNote,
                null, null, 0, null
        );
    }
}
