package com.eml.analyzer.model;

import java.util.List;

public record BatchCorrelationResult(
        int totalFiles,
        int highestRiskScore,
        double averageRiskScore,
        int criticalCount,
        boolean campaignDetected,
        List<SharedIndicator> sharedIps,
        List<SharedIndicator> sharedAsns,
        List<SharedIndicator> sharedMailers,
        List<SharedIndicator> sharedLinks,
        List<SharedIndicator> sharedDomains,
        List<AnalysisResult> results
) {
    public record SharedIndicator(
            String type,
            String value,
            int occurrences,
            List<String> files
    ) {}
}
