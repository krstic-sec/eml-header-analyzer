package com.eml.analyzer.model;

public record HeaderEntry(
        String name,
        String value,
        int startLine,
        int endLine
) {}
