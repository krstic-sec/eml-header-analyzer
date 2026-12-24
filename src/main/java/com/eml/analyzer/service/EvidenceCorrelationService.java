package com.eml.analyzer.service;

import com.eml.analyzer.model.CorrelationGroup;
import com.eml.analyzer.model.EvidenceCorrelation;
import com.eml.analyzer.model.Finding;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Evidence Correlation Engine (Phase 4 Section 5):
 * Connects related non-suppressed findings across independent forensic categories to explain
 * broader phishing and abuse patterns without double-counting duplicate evidence or triggering
 * on isolated single weak indicators.
 */
@Service
public class EvidenceCorrelationService {

    private static final Set<String> IOC_EVIDENCE_KEYS = Set.of(
            "defangedUrl", "url", "targetHost", "punycode", "sha256",
            "domain", "firstDomain", "secondDomain", "ip", "payload", "registrableFromDomain"
    );

    public List<EvidenceCorrelation> correlate(List<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return List.of();
        }

        List<EvidenceCorrelation> correlations = new ArrayList<>();

        List<Finding> identityFindings = filterActiveByCategory(findings, "IDENTITY");
        List<Finding> authFindings = filterActiveByCategory(findings, "AUTHENTICATION");
        List<Finding> infraFindings = filterActiveByCategory(findings, "INFRASTRUCTURE");
        List<Finding> contentFindings = filterActiveByCategory(findings, "CONTENT");
        List<Finding> linkFindings = filterActiveByCategory(findings, "LINKS");
        List<Finding> attFindings = filterActiveByCategory(findings, "ATTACHMENTS");

        // 1. CREDENTIAL_HARVESTING (CORR-CRED-01)
        List<Finding> credGroup = new ArrayList<>();
        credGroup.addAll(identityFindings);
        credGroup.addAll(authFindings);
        linkFindings.stream()
                .filter(f -> f.id().startsWith("LNK-DECEPTIVE")
                        || f.id().startsWith("LNK-QUISH")
                        || f.id().startsWith("LNK-PUNY")
                        || f.id().startsWith("LNK-CREDENTIAL")
                        || f.id().startsWith("LNK-URLHAUS"))
                .forEach(credGroup::add);
        contentFindings.stream()
                .filter(f -> f.id().equals("CNT-HTML-FORM")
                        || f.id().equals("CNT-HTML-PASSWORD")
                        || f.id().equals("CNT-BRAND-IMPERSONATION")
                        || f.id().equals("CNT-BILLING-LURE"))
                .forEach(credGroup::add);

        Set<String> credCats = distinctCategories(credGroup);
        boolean hasCredLure = credGroup.stream().anyMatch(f -> "LINKS".equals(f.category()) || "CONTENT".equals(f.category()));
        boolean hasDirectCredCapture = credGroup.stream().anyMatch(f ->
                f.id().equals("CNT-HTML-FORM")
                        || f.id().equals("CNT-HTML-PASSWORD")
                        || f.id().startsWith("LNK-DECEPTIVE")
                        || f.id().startsWith("LNK-CREDENTIAL")
                        || f.id().startsWith("LNK-QUISH"));
        if (credGroup.size() >= 2 && ((credCats.size() >= 3 && hasCredLure) || (credCats.size() >= 2 && hasDirectCredCapture))) {
            correlations.add(buildCorrelation(
                    "CORR-CRED-01",
                    CorrelationGroup.CREDENTIAL_HARVESTING,
                    "Correlated Credential Harvesting Indicators",
                    "CRITICAL",
                    credGroup,
                    credCats,
                    "Multiple independent indicators suggest possible credential harvesting activity. "
                            + "Sender identity anomalies, authentication failures, deceptive hyperlinks, or embedded credential capture elements collectively elevate risk.",
                    "Correlation across " + credCats.size() + " independent categories increases triage confidence without constituting standalone proof absent endpoint/proxy telemetry."
            ));
        }

        // 2. MALICIOUS_ATTACHMENT (CORR-MAL-01)
        List<Finding> payloadGroup = new ArrayList<>();
        payloadGroup.addAll(attFindings);
        payloadGroup.addAll(identityFindings);
        payloadGroup.addAll(authFindings);
        contentFindings.stream()
                .filter(f -> f.id().equals("CNT-BRAND-IMPERSONATION") || f.id().equals("CNT-BILLING-LURE"))
                .forEach(payloadGroup::add);
        Set<String> payloadCats = distinctCategories(payloadGroup);
        if (!attFindings.isEmpty() && payloadGroup.size() >= 2 && payloadCats.size() >= 2) {
            boolean highRiskAtt = attFindings.stream()
                    .anyMatch(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()));
            if (highRiskAtt) {
                correlations.add(buildCorrelation(
                        "CORR-MAL-01",
                        CorrelationGroup.MALICIOUS_ATTACHMENT,
                        "Suspicious Attachment Delivery with Unverified Origin",
                        "CRITICAL",
                        payloadGroup,
                        payloadCats,
                        "High-risk attachment characteristics (configuration profile, masqueraded magic bytes, encrypted archive, archive bomb, or threat-intel hit) coincide with sender, authentication, or social-engineering lure signals.",
                        "Static file anomalies combined with spoofed or impersonated origin warrant quarantine and isolated sandbox inspection."
                ));
            }
        }

        // 3. BRAND_IMPERSONATION (CORR-BRAND-01)
        Finding brandFinding = contentFindings.stream()
                .filter(f -> "CNT-BRAND-IMPERSONATION".equals(f.id()))
                .findFirst()
                .orElse(null);
        if (brandFinding != null) {
            List<Finding> brandGroup = new ArrayList<>();
            brandGroup.add(brandFinding);
            contentFindings.stream().filter(f -> "CNT-BILLING-LURE".equals(f.id())).forEach(brandGroup::add);
            identityFindings.stream()
                    .filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()))
                    .forEach(brandGroup::add);
            authFindings.stream()
                    .filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()) || "MEDIUM".equals(f.severity()))
                    .forEach(brandGroup::add);
            linkFindings.stream()
                    .filter(f -> f.id().startsWith("LNK-DECEPTIVE")
                            || f.id().startsWith("LNK-PUNY")
                            || f.id().startsWith("LNK-CREDENTIAL")
                            || f.id().startsWith("LNK-QUISH")
                            || f.id().startsWith("LNK-URLHAUS"))
                    .forEach(brandGroup::add);
            attFindings.stream()
                    .filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()))
                    .forEach(brandGroup::add);

            if (brandGroup.size() >= 2) {
                Set<String> brandCats = distinctCategories(brandGroup);
                correlations.add(buildCorrelation(
                        "CORR-BRAND-01",
                        CorrelationGroup.BRAND_IMPERSONATION,
                        "Corroborated Brand Impersonation Pattern",
                        brandCats.size() >= 2 ? "CRITICAL" : "HIGH",
                        brandGroup,
                        brandCats,
                        "Protected brand references from a non-allowlisted sender domain are corroborated by additional lure, authentication, link, or attachment indicators.",
                        "Evaluates official registrable sender domain allowlists combined with corroborating technical or lure signals."
                ));
            }
        }

        // 4. PAYMENT_FRAUD (CORR-PAY-01)
        Finding billingFinding = contentFindings.stream()
                .filter(f -> "CNT-BILLING-LURE".equals(f.id()))
                .findFirst()
                .orElse(null);
        if (billingFinding != null) {
            List<Finding> payGroup = new ArrayList<>();
            payGroup.add(billingFinding);
            if (brandFinding != null) payGroup.add(brandFinding);
            identityFindings.stream()
                    .filter(f -> f.id().startsWith("IDN-DOM-")
                            || f.id().startsWith("IDN-RDAP-")
                            || f.id().equals("IDN-THREAD-01")
                            || f.id().equals("IDN-MULTI-FROM"))
                    .filter(f -> !"LOW".equals(f.severity()))
                    .forEach(payGroup::add);
            authFindings.stream()
                    .filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()))
                    .forEach(payGroup::add);
            linkFindings.stream()
                    .filter(f -> f.id().startsWith("LNK-DECEPTIVE")
                            || f.id().startsWith("LNK-PUNY")
                            || f.id().startsWith("LNK-QUISH")
                            || f.id().startsWith("LNK-URLHAUS"))
                    .forEach(payGroup::add);
            attFindings.stream()
                    .filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()))
                    .forEach(payGroup::add);

            if (payGroup.size() >= 2) {
                Set<String> payCats = distinctCategories(payGroup);
                correlations.add(buildCorrelation(
                        "CORR-PAY-01",
                        CorrelationGroup.PAYMENT_FRAUD,
                        "Payment / Billing Fraud & Account-Update Pretext",
                        payCats.size() >= 2 ? "HIGH" : "MEDIUM",
                        payGroup,
                        payCats,
                        "Billing, invoice, or payment-failure urgency lures coincide with sender diversion, unaligned origin, deceptive destinations, or risky attachments.",
                        "Verify any payment or invoice change out-of-band with the purported vendor before acting."
                ));
            }
        }

        // 5. ACCOUNT_TAKEOVER (CORR-ATO-01)
        List<Finding> atoAnchors = new ArrayList<>();
        attFindings.stream().filter(f -> "ATT-MOBILECONFIG".equals(f.id())).forEach(atoAnchors::add);
        contentFindings.stream().filter(f -> "CNT-HTML-PASSWORD".equals(f.id())).forEach(atoAnchors::add);
        linkFindings.stream().filter(f -> f.id().startsWith("LNK-CREDENTIAL") || f.id().startsWith("LNK-QUISH")).forEach(atoAnchors::add);
        if (!atoAnchors.isEmpty()) {
            List<Finding> atoGroup = new ArrayList<>(atoAnchors);
            if (brandFinding != null && !atoGroup.contains(brandFinding)) atoGroup.add(brandFinding);
            if (billingFinding != null && !atoGroup.contains(billingFinding)) atoGroup.add(billingFinding);
            identityFindings.stream()
                    .filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()))
                    .filter(f -> !atoGroup.contains(f))
                    .forEach(atoGroup::add);
            authFindings.stream()
                    .filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()))
                    .filter(f -> !atoGroup.contains(f))
                    .forEach(atoGroup::add);
            Set<String> atoCats = distinctCategories(atoGroup);
            if (atoGroup.size() >= 2 && atoCats.size() >= 2) {
                correlations.add(buildCorrelation(
                        "CORR-ATO-01",
                        CorrelationGroup.ACCOUNT_TAKEOVER,
                        "Account / Device Takeover Vector",
                        "CRITICAL",
                        atoGroup,
                        atoCats,
                        "Direct account or device takeover mechanisms (configuration profile enrollment, inline password capture, QR MFA enrollment lure, or authority-spoofed login URI) align with impersonation or authentication anomalies.",
                        "High-impact persistence or session-compromise vector; audit affected user sessions, enrolled MDM profiles, and MFA devices if interacted with."
                ));
            }
        }

        // 6. INFRASTRUCTURE_ABUSE (CORR-INFRA-01)
        List<Finding> infraGroup = new ArrayList<>(infraFindings);
        identityFindings.stream()
                .filter(f -> f.id().contains("RDAP") || (f.id().contains("DOM") && !"LOW".equals(f.severity())))
                .forEach(infraGroup::add);
        authFindings.stream()
                .filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()))
                .forEach(infraGroup::add);
        Set<String> infraCats = distinctCategories(infraGroup);
        if (!infraFindings.isEmpty() && infraGroup.size() >= 2 && infraCats.size() >= 2) {
            correlations.add(buildCorrelation(
                    "CORR-INFRA-01",
                    CorrelationGroup.INFRASTRUCTURE_ABUSE,
                    "Hostile Sending Infrastructure & Domain Anomalies",
                    "HIGH",
                    infraGroup,
                    infraCats,
                    "Sending infrastructure reputation hits (DNSBL, AbuseIPDB, VirusTotal, Tor, suspicious mailer, or routing skew) corroborate newly staged domains or authentication failures.",
                    "Reputation listings reflect network telemetry at lookup time; cross-check against perimeter MTA connection logs."
            ));
        }

        // 7. SENDER_SPOOFING (CORR-SPOOF-01)
        List<Finding> strongIdentitySpoof = identityFindings.stream()
                .filter(f -> "IDN-MULTI-FROM".equals(f.id())
                        || f.id().startsWith("IDN-PUNY-")
                        || (f.id().startsWith("IDN-DOM-") && ("HIGH".equals(f.severity()) || "CRITICAL".equals(f.severity()))))
                .toList();
        List<Finding> strongAuthFail = authFindings.stream()
                .filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()))
                .toList();
        if (!strongIdentitySpoof.isEmpty() && !strongAuthFail.isEmpty()) {
            List<Finding> spoofGroup = new ArrayList<>();
            spoofGroup.addAll(strongIdentitySpoof);
            spoofGroup.addAll(strongAuthFail);
            Set<String> spoofCats = distinctCategories(spoofGroup);
            correlations.add(buildCorrelation(
                    "CORR-SPOOF-01",
                    CorrelationGroup.SENDER_SPOOFING,
                    "Unauthenticated Sender Domain Spoofing",
                    "HIGH",
                    spoofGroup,
                    spoofCats,
                    "Header-level sender identity spoofing (domain divergence, duplicate From headers, or IDN homograph sender) is corroborated by SPF, DKIM, DMARC, or ARC verification failures.",
                    "Distinguishes unauthorized sender spoofing from legitimate third-party ESP delegation where SPF/DKIM/DMARC alignment passes."
            ));
        }

        // Preserve filter-evasion cluster when multiple non-trivial evasion signals appear together
        List<Finding> evasionGroup = new ArrayList<>();
        contentFindings.stream()
                .filter(f -> f.id().equals("CNT-MIME-MISMATCH")
                        || f.id().equals("CNT-HTML-HIDDEN")
                        || f.id().equals("CNT-HTML-DATAURI")
                        || f.id().equals("CNT-PIXEL"))
                .forEach(evasionGroup::add);
        linkFindings.stream().filter(f -> f.id().startsWith("LNK-QUISH")).forEach(evasionGroup::add);
        boolean hasHardEvasion = evasionGroup.stream().anyMatch(f -> !"CNT-PIXEL".equals(f.id()));
        if (evasionGroup.size() >= 2 && hasHardEvasion) {
            Set<String> evCats = distinctCategories(evasionGroup);
            correlations.add(buildCorrelation(
                    "CORR-EVADE-01",
                    CorrelationGroup.CREDENTIAL_HARVESTING,
                    "Content Evasion & Obfuscation Techniques",
                    "HIGH",
                    evasionGroup,
                    evCats,
                    "Multiple content evasion mechanisms (multipart text/HTML divergence, hidden CSS padding, data URIs, QR code URLs, or tracking beacons) appear together.",
                    "Some marketing templates use tracking pixels; evaluate alongside authentication alignment and destination reputation."
            ));
        }

        return correlations;
    }

    private EvidenceCorrelation buildCorrelation(
            String id,
            CorrelationGroup group,
            String patternName,
            String severity,
            List<Finding> members,
            Set<String> categories,
            String explanation,
            String confidenceNote
    ) {
        List<Finding> uniqueMembers = new ArrayList<>(new LinkedHashMap<String, Finding>() {{
            for (Finding f : members) putIfAbsent(f.id(), f);
        }}.values());

        return new EvidenceCorrelation(
                id,
                group.name(),
                patternName,
                severity,
                categories.size(),
                uniqueMembers.stream().map(Finding::id).toList(),
                new ArrayList<>(categories),
                collectSharedAndPrimaryIocs(uniqueMembers),
                buildSupportingEvidence(uniqueMembers),
                explanation,
                confidenceNote
        );
    }

    private static List<String> collectSharedAndPrimaryIocs(List<Finding> members) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (Finding f : members) {
            Set<String> perFinding = new LinkedHashSet<>();
            if (f.relatedIndicators() != null) {
                for (String ind : f.relatedIndicators()) {
                    if (ind != null && !ind.isBlank()) perFinding.add(ind.trim());
                }
            }
            if (f.evidence() != null) {
                for (Map.Entry<String, String> e : f.evidence().entrySet()) {
                    if (IOC_EVIDENCE_KEYS.contains(e.getKey())
                            && e.getValue() != null
                            && !e.getValue().isBlank()
                            && !"null".equalsIgnoreCase(e.getValue())) {
                        perFinding.add(e.getValue().trim());
                    }
                }
            }
            for (String ioc : perFinding) {
                counts.merge(ioc, 1, Integer::sum);
            }
        }
        List<String> ordered = new ArrayList<>();
        counts.forEach((ioc, c) -> {
            if (c >= 2 && ordered.size() < 10) ordered.add(ioc);
        });
        counts.forEach((ioc, c) -> {
            if (c == 1 && ordered.size() < 10) ordered.add(ioc);
        });
        return ordered;
    }

    private static List<String> buildSupportingEvidence(List<Finding> members) {
        List<String> list = new ArrayList<>();
        for (Finding f : members) {
            StringBuilder sb = new StringBuilder();
            sb.append(f.id()).append(" (").append(f.category()).append("/").append(f.severity()).append("): ").append(f.title());
            if (f.evidence() != null && !f.evidence().isEmpty()) {
                List<String> kv = new ArrayList<>();
                for (Map.Entry<String, String> e : f.evidence().entrySet()) {
                    if (e.getValue() != null && !e.getValue().isBlank() && kv.size() < 2) {
                        String val = e.getValue().length() > 72 ? e.getValue().substring(0, 69) + "..." : e.getValue();
                        kv.add(e.getKey() + "=" + val);
                    }
                }
                if (!kv.isEmpty()) {
                    sb.append(" [").append(String.join(", ", kv)).append("]");
                }
            }
            list.add(sb.toString());
        }
        return list;
    }

    private List<Finding> filterActiveByCategory(List<Finding> findings, String category) {
        return findings.stream()
                .filter(f -> !f.duplicateSuppressed())
                .filter(f -> category.equalsIgnoreCase(f.category()))
                .filter(f -> f.baseWeight() > 0 && !"INFO".equalsIgnoreCase(f.severity()))
                .toList();
    }

    private Set<String> distinctCategories(List<Finding> list) {
        Set<String> set = new LinkedHashSet<>();
        for (Finding f : list) set.add(f.category());
        return set;
    }
}
