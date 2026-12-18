package com.eml.analyzer.model;

import java.util.List;

/**
 * Independent RFC 7489 DMARC message evaluation, explicitly separating:
 * 1. Published DMARC policy discovery ({@code policyDiscoveryStatus}, {@code publishedPolicy}, {@code effectivePolicy}).
 * 2. Raw SPF authentication vs. SPF identifier alignment ({@code aspf}: {@code r} relaxed / {@code s} strict).
 * 3. Raw DKIM authentication vs. DKIM identifier alignment ({@code adkim}: {@code r} relaxed / {@code s} strict).
 * 4. Overall message DMARC evaluation outcome ({@code PASS}, {@code FAIL}, {@code NO_POLICY}, {@code INDETERMINATE}, {@code PERMERROR}).
 */
public record DmarcEvaluationResult(
        String fromDomain,
        String fromOrganizationalDomain,
        String policyDiscoveryStatus,
        String publishedPolicy,
        String effectivePolicy,
        String aspfMode,
        String adkimMode,
        String spfIdentityDomain,
        String spfAuthStatus,
        String spfAuthSource,
        boolean spfAuthenticated,
        boolean spfAligned,
        boolean spfDmarcPass,
        List<String> authenticatedDkimDomains,
        String dkimAuthSource,
        boolean dkimAuthenticated,
        boolean dkimAligned,
        boolean dkimDmarcPass,
        String evaluationResult,
        String explanation
) {}
