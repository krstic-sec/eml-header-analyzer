package com.eml.analyzer.service;

import com.eml.analyzer.model.EvidenceCorrelation;
import com.eml.analyzer.model.Finding;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Evidence Correlation Engine:
 * Connects related findings across independent forensic categories to explain
 * attack narratives while explicitly distinguishing correlation from proof.
 */
@Service
public class EvidenceCorrelationService {

    public List<EvidenceCorrelation> correlate(List<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return List.of();
        }

        List<EvidenceCorrelation> correlations = new ArrayList<>();

        List<Finding> identityFindings = filterByCategory(findings, "IDENTITY");
        List<Finding> authFindings = filterByCategory(findings, "AUTHENTICATION");
        List<Finding> infraFindings = filterByCategory(findings, "INFRASTRUCTURE");
        List<Finding> contentFindings = filterByCategory(findings, "CONTENT");
        List<Finding> linkFindings = filterByCategory(findings, "LINKS");
        List<Finding> attFindings = filterByCategory(findings, "ATTACHMENTS");

        // Pattern 1: Credential Harvesting Campaign
        List<Finding> credGroup = new ArrayList<>();
        credGroup.addAll(identityFindings);
        credGroup.addAll(authFindings);
        linkFindings.stream().filter(f -> f.id().startsWith("LNK-DECEPTIVE") || f.id().startsWith("LNK-QUISH") || f.id().startsWith("LNK-PUNY")).forEach(credGroup::add);
        contentFindings.stream().filter(f -> f.id().equals("CNT-HTML-FORM") || f.id().equals("CNT-HTML-PASSWORD")
                || f.id().equals("CNT-BRAND-IMPERSONATION") || f.id().equals("CNT-BILLING-LURE")).forEach(credGroup::add);

        Set<String> credCats = distinctCategories(credGroup);
        boolean hasCredLure = credGroup.stream().anyMatch(f -> "LINKS".equals(f.category()) || "CONTENT".equals(f.category()));
        if (credCats.size() >= 3 && hasCredLure) {
            correlations.add(new EvidenceCorrelation(
                    "CORR-CRED-01",
                    "Correlated Credential Harvesting Indicators",
                    "CRITICAL",
                    credCats.size(),
                    credGroup.stream().map(Finding::id).toList(),
                    new ArrayList<>(credCats),
                    "Multiple independent indicators suggest possible credential harvesting activity. " +
                            "Sender identity anomalies, failed authentication alignment, and deceptive links or embedded credential forms collectively elevate the risk assessment.",
                    "Correlation across " + credCats.size() + " independent categories increases triage confidence but does not constitute standalone proof without endpoint or proxy telemetry."
            ));
        }

        // Pattern 2: Malicious Payload / Weaponized Attachment Delivery
        List<Finding> payloadGroup = new ArrayList<>();
        payloadGroup.addAll(attFindings);
        payloadGroup.addAll(identityFindings);
        payloadGroup.addAll(authFindings);
        // Brand impersonation / billing lure content provides the social-engineering pretext for attachment delivery
        contentFindings.stream().filter(f -> f.id().equals("CNT-BRAND-IMPERSONATION") || f.id().equals("CNT-BILLING-LURE"))
                .forEach(payloadGroup::add);
        Set<String> payloadCats = distinctCategories(payloadGroup);
        if (!attFindings.isEmpty() && payloadCats.size() >= 2) {
            boolean highRiskAtt = attFindings.stream().anyMatch(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity()));
            if (highRiskAtt) {
                correlations.add(new EvidenceCorrelation(
                        "CORR-MAL-01",
                        "Suspicious Attachment Delivery with Unverified Origin",
                        "CRITICAL",
                        payloadCats.size(),
                        payloadGroup.stream().map(Finding::id).toList(),
                        new ArrayList<>(payloadCats),
                        "High-risk attachment characteristics (masqueraded filename, encrypted archive, archive limit trigger, or threat-intel hit) coincide with sender identity or authentication failures.",
                        "Static file anomalies combined with spoofed origin strongly warrant sandbox detonation or quarantine prior to user delivery."
                ));
            }
        }

        // Pattern 3: Malicious Sending Infrastructure & Newly Staged Domain
        List<Finding> infraGroup = new ArrayList<>();
        infraGroup.addAll(infraFindings);
        identityFindings.stream().filter(f -> f.id().contains("RDAP") || f.id().contains("DOM")).forEach(infraGroup::add);
        authFindings.stream().filter(f -> "CRITICAL".equals(f.severity()) || "HIGH".equals(f.severity())).forEach(infraGroup::add);
        Set<String> infraCats = distinctCategories(infraGroup);
        if (!infraFindings.isEmpty() && infraCats.size() >= 2) {
            correlations.add(new EvidenceCorrelation(
                    "CORR-INFRA-01",
                    "Hostile Sending Infrastructure & Domain Anomalies",
                    "HIGH",
                    infraCats.size(),
                    infraGroup.stream().map(Finding::id).toList(),
                    new ArrayList<>(infraCats),
                    "Sending infrastructure reputation hits (DNSBL, AbuseIPDB, VirusTotal, Tor, or routing skew) corroborate domain or authentication anomalies.",
                    "Reputation listings reflect current network state at lookup time; verify against internal mail gateway logs."
            ));
        }

        // Pattern 4: Filter Evasion & Obfuscation Cluster
        List<Finding> evasionGroup = new ArrayList<>();
        contentFindings.stream().filter(f -> f.id().equals("CNT-MIME-MISMATCH") || f.id().equals("CNT-HTML-HIDDEN") || f.id().equals("CNT-HTML-DATAURI") || f.id().equals("CNT-PIXEL")).forEach(evasionGroup::add);
        linkFindings.stream().filter(f -> f.id().startsWith("LNK-QUISH")).forEach(evasionGroup::add);
        if (evasionGroup.size() >= 2) {
            Set<String> evCats = distinctCategories(evasionGroup);
            correlations.add(new EvidenceCorrelation(
                    "CORR-EVADE-01",
                    "Content Evasion & Obfuscation Techniques",
                    "HIGH",
                    evCats.size(),
                    evasionGroup.stream().map(Finding::id).toList(),
                    new ArrayList<>(evCats),
                    "Multiple content evasion mechanisms (multipart text/HTML divergence, hidden CSS padding, QR code URLs, or tracking beacons) appear together, suggesting deliberate attempt to bypass text-based security gateways.",
                    "Some marketing emails also use tracking pixels or multipart templates; evaluate in context with authentication and link reputation."
            ));
        }

        return correlations;
    }

    private List<Finding> filterByCategory(List<Finding> findings, String category) {
        return findings.stream()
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
