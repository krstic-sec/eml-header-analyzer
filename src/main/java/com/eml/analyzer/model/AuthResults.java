package com.eml.analyzer.model;

import java.util.List;

public record AuthResults(
        AuthProtocolStatus spf,
        AuthProtocolStatus dkim,
        AuthProtocolStatus dmarc,
        List<String> rawAuthenticationHeaders
) {}
