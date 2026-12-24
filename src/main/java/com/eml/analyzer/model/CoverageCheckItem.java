package com.eml.analyzer.model;

/**
 * Per-area execution status and weight contribution for Phase 4 Analysis Coverage.
 * Areas with {@link CoverageCheckState#NOT_APPLICABLE} are excluded from the coverage denominator.
 */
public record CoverageCheckItem(
        String areaId,
        String areaName,
        CoverageCheckState state,
        int weight,
        String detail
) {}
