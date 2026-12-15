package com.eml.analyzer.model;

public record DomainMismatchWarning(
        String comparedFields,
        String severity,
        String message,
        String firstDomain,
        String secondDomain
) {}
