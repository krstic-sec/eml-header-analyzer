package com.eml.analyzer.model;

/**
 * Analytical correlation pattern classifications linking multiple independent findings.
 * Correlation groups explain cross-category relationships and are distinct from the six risk categories.
 */
public enum CorrelationGroup {
    BRAND_IMPERSONATION,
    CREDENTIAL_HARVESTING,
    PAYMENT_FRAUD,
    ACCOUNT_TAKEOVER,
    MALICIOUS_ATTACHMENT,
    INFRASTRUCTURE_ABUSE,
    SENDER_SPOOFING
}
