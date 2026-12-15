package com.eml.analyzer.service;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.BatchCorrelationResult;
import com.eml.analyzer.model.BatchCorrelationResult.SharedIndicator;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.ReceivedHop;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class BatchCorrelationService {

    public BatchCorrelationResult correlate(List<AnalysisResult> results) {
        int total = results.size();
        int highest = results.stream().mapToInt(AnalysisResult::riskScore).max().orElse(0);
        double avg = results.stream().mapToInt(AnalysisResult::riskScore).average().orElse(0.0);
        int criticalCount = (int) results.stream()
                .filter(r -> "CRITICAL".equalsIgnoreCase(r.riskLevel()) || "HIGH".equalsIgnoreCase(r.riskLevel()))
                .count();

        Map<String, Set<String>> ipMap = new LinkedHashMap<>();
        Map<String, Set<String>> asnMap = new LinkedHashMap<>();
        Map<String, Set<String>> mailerMap = new LinkedHashMap<>();
        Map<String, Set<String>> linkMap = new LinkedHashMap<>();
        Map<String, Set<String>> domainMap = new LinkedHashMap<>();

        for (AnalysisResult r : results) {
            String src = r.sourceName();

            for (ReceivedHop hop : r.receivedHops()) {
                for (IpEnrichment ip : hop.enrichedIps()) {
                    if (!ip.internal()) {
                        ipMap.computeIfAbsent(ip.ip(), k -> new LinkedHashSet<>()).add(src);
                        if (ip.asn() != null && !ip.asn().isBlank() && !"N/A".equalsIgnoreCase(ip.asn()) && !"PRIVATE".equalsIgnoreCase(ip.asn())) {
                            asnMap.computeIfAbsent(ip.asn(), k -> new LinkedHashSet<>()).add(src);
                        }
                    }
                }
            }

            if (r.xMailer() != null && !r.xMailer().isBlank()) {
                mailerMap.computeIfAbsent(r.xMailer().trim(), k -> new LinkedHashSet<>()).add(src);
            }

            for (ExtractedLink link : r.extractedLinks()) {
                if (link.defangedUrl() != null && !link.defangedUrl().isBlank()) {
                    linkMap.computeIfAbsent(link.defangedUrl(), k -> new LinkedHashSet<>()).add(src);
                }
            }

            if (r.returnPath() != null && r.returnPath().domain() != null) {
                domainMap.computeIfAbsent(r.returnPath().domain(), k -> new LinkedHashSet<>()).add(src);
            }
            if (r.replyTo() != null && r.replyTo().domain() != null) {
                domainMap.computeIfAbsent(r.replyTo().domain(), k -> new LinkedHashSet<>()).add(src);
            }
        }

        List<SharedIndicator> sharedIps = toShared("IP", ipMap);
        List<SharedIndicator> sharedAsns = toShared("ASN", asnMap);
        List<SharedIndicator> sharedMailers = toShared("X-MAILER", mailerMap);
        List<SharedIndicator> sharedLinks = toShared("URL", linkMap);
        List<SharedIndicator> sharedDomains = toShared("DOMAIN", domainMap);

        boolean campaignDetected = total > 1 && (
                !sharedIps.isEmpty() || !sharedMailers.isEmpty() || !sharedLinks.isEmpty() || !sharedDomains.isEmpty()
        );

        return new BatchCorrelationResult(
                total,
                highest,
                Math.round(avg * 10.0) / 10.0,
                criticalCount,
                campaignDetected,
                sharedIps,
                sharedAsns,
                sharedMailers,
                sharedLinks,
                sharedDomains,
                results
        );
    }

    private List<SharedIndicator> toShared(String type, Map<String, Set<String>> map) {
        List<SharedIndicator> list = new ArrayList<>();
        for (Map.Entry<String, Set<String>> e : map.entrySet()) {
            if (e.getValue().size() >= 2) {
                list.add(new SharedIndicator(type, e.getKey(), e.getValue().size(), new ArrayList<>(e.getValue())));
            }
        }
        list.sort(Comparator.comparingInt(SharedIndicator::occurrences).reversed());
        return list;
    }
}
