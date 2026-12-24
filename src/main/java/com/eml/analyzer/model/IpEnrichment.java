package com.eml.analyzer.model;

import com.eml.analyzer.integration.LookupStatus;

import java.util.Locale;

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
        AbuseIpDbResult abuseIpDb,
        LookupStatus ptrLookupStatus,
        String ptrFailureDetail,
        LookupStatus geoLookupStatus,
        String geoFailureDetail,
        String lookupTimestamp,
        Long cacheTtlSeconds
) {

    public IpEnrichment {
        if (ptrLookupStatus == null) {
            ptrLookupStatus = inferPtrStatus(internal, ptrRecord, country);
        }
        if (geoLookupStatus == null) {
            geoLookupStatus = inferGeoStatus(internal, country, city, isp);
        }
    }

    public IpEnrichment(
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
    ) {
        this(
                ip,
                version,
                internal,
                ptrRecord,
                country,
                countryCode,
                city,
                asn,
                isp,
                cached,
                spamhaus,
                virusTotal,
                abuseIpDb,
                inferPtrStatus(internal, ptrRecord, country),
                "TIMEOUT".equalsIgnoreCase(ptrRecord) ? "Reverse DNS PTR lookup timed out" : null,
                inferGeoStatus(internal, country, city, isp),
                inferGeoError(internal, country, city, isp),
                null,
                null
        );
    }

    private static LookupStatus inferPtrStatus(boolean internal, String ptrRecord, String country) {
        if (internal) {
            return LookupStatus.NOT_APPLICABLE;
        }
        if ("AIR-GAPPED".equalsIgnoreCase(country)) {
            return LookupStatus.AIR_GAPPED;
        }
        if ("OFFLINE".equalsIgnoreCase(country) || "SKIPPED".equalsIgnoreCase(ptrRecord)) {
            return LookupStatus.DISABLED;
        }
        if ("TIMEOUT".equalsIgnoreCase(ptrRecord)) {
            return LookupStatus.TIMEOUT;
        }
        if ("LOOKUP_FAILED".equalsIgnoreCase(ptrRecord)) {
            return LookupStatus.LOOKUP_FAILED;
        }
        if (ptrRecord == null || ptrRecord.isBlank() || "NO PTR".equalsIgnoreCase(ptrRecord)) {
            return LookupStatus.NO_RESULT;
        }
        return LookupStatus.CLEAN;
    }

    private static LookupStatus inferGeoStatus(boolean internal, String country, String city, String isp) {
        if (internal) {
            return LookupStatus.NOT_APPLICABLE;
        }
        if ("AIR-GAPPED".equalsIgnoreCase(country)) {
            return LookupStatus.AIR_GAPPED;
        }
        if ("OFFLINE".equalsIgnoreCase(country)) {
            return LookupStatus.DISABLED;
        }
        String cityLower = city != null ? city.toLowerCase(Locale.ROOT) : "";
        String ispLower = isp != null ? isp.toLowerCase(Locale.ROOT) : "";
        if (cityLower.contains("timed out") || ispLower.contains("timed out")) {
            return LookupStatus.TIMEOUT;
        }
        if (cityLower.contains("disabled") || ispLower.contains("disabled")) {
            return LookupStatus.DISABLED;
        }
        if (country == null || country.isBlank() || "N/A".equalsIgnoreCase(country)) {
            return LookupStatus.NO_RESULT;
        }
        return LookupStatus.CLEAN;
    }

    private static String inferGeoError(boolean internal, String country, String city, String isp) {
        if (internal) {
            return null;
        }
        LookupStatus st = inferGeoStatus(false, country, city, isp);
        if (st == LookupStatus.TIMEOUT) {
            return "GeoIP lookup timed out";
        }
        if (st == LookupStatus.DISABLED) {
            return (city != null && !city.isBlank() && !"N/A".equalsIgnoreCase(city)) ? city : "GeoIP lookup disabled";
        }
        return null;
    }
}
