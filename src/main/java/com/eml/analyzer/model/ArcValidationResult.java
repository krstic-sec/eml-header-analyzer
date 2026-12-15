package com.eml.analyzer.model;

import java.util.List;

public record ArcValidationResult(
        boolean present,
        int instanceCount,
        String chainValidationStatus,
        List<String> sealStatuses,
        String note
) {}
