package com.eml.analyzer.model;

import java.util.List;

public record RedirectTraceResult(
        String initialDefangedUrl,
        String finalDefangedUrl,
        List<RedirectHop> hops,
        boolean redirected,
        boolean ssrfBlocked,
        String error
) {
    public record RedirectHop(
            int step,
            String defangedUrl,
            String resolvedIp,
            int statusCode,
            String nextLocationDefanged,
            boolean blocked,
            String note
    ) {}
}
