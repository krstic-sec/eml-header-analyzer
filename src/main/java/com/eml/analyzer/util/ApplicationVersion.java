package com.eml.analyzer.util;

/**
 * Resolves the active EML.FORENSICS application version consistently across runtime JARs and test suites.
 */
public final class ApplicationVersion {

    public static final String DEFAULT_VERSION = "2.0.0";

    private ApplicationVersion() {
    }

    public static String current() {
        Package pkg = ApplicationVersion.class.getPackage();
        if (pkg != null) {
            String implVersion = pkg.getImplementationVersion();
            if (implVersion != null && !implVersion.isBlank()) {
                return implVersion.trim();
            }
        }
        return DEFAULT_VERSION;
    }
}
