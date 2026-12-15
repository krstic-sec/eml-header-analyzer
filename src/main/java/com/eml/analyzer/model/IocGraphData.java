package com.eml.analyzer.model;

import java.util.List;

/**
 * Evidence-driven IOC relationship graph (separate from mail routing hop graph).
 */
public record IocGraphData(
        List<GraphNode> nodes,
        List<GraphEdge> edges
) {
    public record GraphNode(
            String id,
            String type,
            String label,
            String severity
    ) {}

    public record GraphEdge(
            String from,
            String to,
            String relation
    ) {}
}
