package com.eml.analyzer.model;

public record RawHeaderRequest(
        String rawHeaders,
        String sourceName,
        Boolean airGapped,
        Boolean redactPii
) {}
