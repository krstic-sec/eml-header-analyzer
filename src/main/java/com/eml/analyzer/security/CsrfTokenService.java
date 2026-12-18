package com.eml.analyzer.security;

import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Per-boot cryptographic CSRF token generator and constant-time validator
 * protecting local state-changing endpoints without requiring a desktop login flow.
 */
@Service
public class CsrfTokenService {

    public static final String CSRF_COOKIE_NAME = "EML-CSRF-TOKEN";
    public static final String CSRF_HEADER_NAME = "X-CSRF-Token";

    private final String token;
    private final byte[] tokenBytes;

    public CsrfTokenService() {
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        this.token = HexFormat.of().formatHex(random);
        this.tokenBytes = this.token.getBytes(StandardCharsets.UTF_8);
    }

    public String getToken() {
        return token;
    }

    public boolean isValid(String candidate) {
        if (candidate == null || candidate.isBlank()) {
            return false;
        }
        byte[] candidateBytes = candidate.trim().getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(tokenBytes, candidateBytes);
    }
}
