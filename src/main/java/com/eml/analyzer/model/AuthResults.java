package com.eml.analyzer.model;

import java.util.List;

public record AuthResults(
        AuthProtocolStatus spf,
        AuthProtocolStatus dkim,
        AuthProtocolStatus dmarc,
        List<String> rawAuthenticationHeaders,
        DmarcEvaluationResult dmarcEvaluation,
        AuthenticationLayerSummary layerSummary
) {
    public AuthResults(
            AuthProtocolStatus spf,
            AuthProtocolStatus dkim,
            AuthProtocolStatus dmarc,
            List<String> rawAuthenticationHeaders
    ) {
        this(spf, dkim, dmarc, rawAuthenticationHeaders, null, null);
    }

    public AuthResults(
            AuthProtocolStatus spf,
            AuthProtocolStatus dkim,
            AuthProtocolStatus dmarc,
            List<String> rawAuthenticationHeaders,
            DmarcEvaluationResult dmarcEvaluation
    ) {
        this(spf, dkim, dmarc, rawAuthenticationHeaders, dmarcEvaluation, null);
    }
}
