package com.eml.analyzer.model;

public record AddressInfo(
        String raw,
        String displayName,
        String email,
        String domain,
        String registrableDomain,
        boolean present
) {
    public static AddressInfo missing() {
        return new AddressInfo(null, null, null, null, null, false);
    }
}
