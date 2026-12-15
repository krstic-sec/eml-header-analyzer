package com.eml.analyzer.model;

public record HtmlObfuscationFinding(
        String code,
        String severity,
        String title,
        String detail,
        String snippet
) {}
