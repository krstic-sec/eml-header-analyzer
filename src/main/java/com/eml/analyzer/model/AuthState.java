package com.eml.analyzer.model;

import java.util.List;
import java.util.Locale;

/**
 * Standardized protocol authentication and evaluation state taxonomy.
 * Preserves distinct operational semantics without collapsing SOFTFAIL, NEUTRAL,
 * NONE, TEMPERROR, PERMERROR, NOT_EVALUATED, UNAVAILABLE, or INVALID into generic PASS/FAIL.
 */
public enum AuthState {
    PASS,
    FAIL,
    SOFTFAIL,
    NEUTRAL,
    NONE,
    TEMPERROR,
    PERMERROR,
    NOT_EVALUATED,
    UNAVAILABLE,
    INVALID;

    public static AuthState fromMtaReportedToken(String rawToken, boolean sourceHeaderPresent) {
        if (rawToken == null || rawToken.isBlank()) {
            return NOT_EVALUATED;
        }
        String norm = rawToken.trim().toUpperCase(Locale.ROOT);
        return switch (norm) {
            case "PASS" -> PASS;
            case "FAIL", "HARDFAIL" -> FAIL;
            case "SOFTFAIL" -> SOFTFAIL;
            case "NEUTRAL", "POLICY" -> NEUTRAL;
            case "NONE", "BESTGUESSPASS" -> sourceHeaderPresent ? NONE : NOT_EVALUATED;
            case "TEMPERROR" -> TEMPERROR;
            case "PERMERROR" -> PERMERROR;
            case "NOT_EVALUATED" -> NOT_EVALUATED;
            case "UNAVAILABLE" -> UNAVAILABLE;
            default -> INVALID;
        };
    }

    public static AuthState fromIndependentSpf(DnsSpfRecord spf) {
        if (spf == null || spf.evaluationResult() == null) {
            return UNAVAILABLE;
        }
        return switch (spf.evaluationResult().toUpperCase(Locale.ROOT)) {
            case "PASS" -> PASS;
            case "FAIL" -> FAIL;
            case "SOFTFAIL" -> SOFTFAIL;
            case "NEUTRAL" -> NEUTRAL;
            case "NONE" -> NONE;
            case "TEMPERROR" -> TEMPERROR;
            case "PERMERROR" -> PERMERROR;
            case "POLICY_ONLY", "INCOMPLETE", "NOT_EVALUATED" -> NOT_EVALUATED;
            case "AIR_GAPPED", "DISABLED", "UNAVAILABLE", "LOOKUP_FAILED" -> UNAVAILABLE;
            default -> INVALID;
        };
    }

    public static AuthState fromIndependentDkim(DkimVerificationResult dkim) {
        if (dkim == null || dkim.status() == null) {
            return NONE;
        }
        return switch (dkim.status().toUpperCase(Locale.ROOT)) {
            case "VERIFIED" -> PASS;
            case "SIGNATURE_FAILED", "SIGNATURE_INVALID", "BODY_HASH_MISMATCH", "KEY_REVOKED" -> FAIL;
            case "KEY_NOT_FOUND", "INVALID_PUBLIC_KEY", "UNSUPPORTED_ALGORITHM" -> PERMERROR;
            case "MALFORMED_SIGNATURE" -> INVALID;
            case "VERIFICATION_INCOMPLETE" -> UNAVAILABLE;
            default -> NOT_EVALUATED;
        };
    }

    public static AuthState fromIndependentDkimList(List<DkimVerificationResult> verifications) {
        if (verifications == null || verifications.isEmpty()) {
            return NONE;
        }
        boolean anyFail = false;
        boolean anyInvalid = false;
        boolean anyPermError = false;
        boolean anyUnavailable = false;
        for (DkimVerificationResult dv : verifications) {
            AuthState st = fromIndependentDkim(dv);
            if (st == PASS) {
                return PASS;
            }
            if (st == FAIL) anyFail = true;
            else if (st == INVALID) anyInvalid = true;
            else if (st == PERMERROR) anyPermError = true;
            else if (st == UNAVAILABLE) anyUnavailable = true;
        }
        if (anyFail) return FAIL;
        if (anyInvalid) return INVALID;
        if (anyPermError) return PERMERROR;
        if (anyUnavailable) return UNAVAILABLE;
        return NOT_EVALUATED;
    }

    public static AuthState fromIndependentDmarc(DmarcEvaluationResult dmarc) {
        if (dmarc == null || dmarc.evaluationResult() == null) {
            return NOT_EVALUATED;
        }
        if ("INVALID_HEADER".equalsIgnoreCase(dmarc.policyDiscoveryStatus())) {
            return INVALID;
        }
        return switch (dmarc.evaluationResult().toUpperCase(Locale.ROOT)) {
            case "PASS" -> PASS;
            case "FAIL" -> FAIL;
            case "NO_POLICY", "NONE" -> NONE;
            case "PERMERROR" -> PERMERROR;
            case "TEMPERROR" -> TEMPERROR;
            case "INDETERMINATE" ->
                    ("AIR_GAPPED".equalsIgnoreCase(dmarc.policyDiscoveryStatus())
                            || "DISABLED".equalsIgnoreCase(dmarc.policyDiscoveryStatus())
                            || "LOOKUP_FAILED".equalsIgnoreCase(dmarc.policyDiscoveryStatus()))
                            ? UNAVAILABLE
                            : NOT_EVALUATED;
            default -> NOT_EVALUATED;
        };
    }

    public static AuthState fromIndependentArc(ArcValidationResult arc) {
        if (arc == null || !arc.present()) {
            return NONE;
        }
        String st = arc.chainValidationStatus() != null ? arc.chainValidationStatus().toUpperCase(Locale.ROOT) : "";
        return switch (st) {
            case "CRYPTO_VERIFIED" -> PASS;
            case "CRYPTO_FAIL" -> FAIL;
            case "FAIL" -> "STRUCTURAL_FAILURE".equalsIgnoreCase(arc.verificationLevel()) ? INVALID : FAIL;
            case "INVALID_CHAIN", "INCOMPLETE_CHAIN" -> INVALID;
            case "REPORTED_PASS_UNVERIFIED" -> UNAVAILABLE;
            default -> NOT_EVALUATED;
        };
    }

    public boolean isDefiniteFailure() {
        return this == FAIL || this == PERMERROR || this == INVALID;
    }

    public boolean isMissingOrUnavailable() {
        return this == NONE || this == NOT_EVALUATED || this == UNAVAILABLE || this == TEMPERROR;
    }
}
