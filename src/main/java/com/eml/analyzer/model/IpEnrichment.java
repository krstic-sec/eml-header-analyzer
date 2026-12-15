package com.eml.analyzer.model;

public record IpEnrichment(
        String ip,
        String version,
        boolean internal,
        String ptrRecord,
        String country,
        String countryCode,
        String city,
        String asn,
        String isp,
        boolean cached,
        SpamhausResult spamhaus,
        VirusTotalResult virusTotal,
        AbuseIpDbResult abuseIpDb
) {}
