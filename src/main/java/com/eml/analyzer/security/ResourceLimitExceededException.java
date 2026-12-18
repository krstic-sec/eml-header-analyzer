package com.eml.analyzer.security;

/**
 * Thrown when concurrent analysis permits, batch budgets, or per-operation deadlines
 * are exhausted, allowing deterministic HTTP 429 / fail-fast backpressure instead of resource exhaustion.
 */
public class ResourceLimitExceededException extends RuntimeException {

    public ResourceLimitExceededException(String message) {
        super(message);
    }

    public ResourceLimitExceededException(String message, Throwable cause) {
        super(message, cause);
    }
}
