package com.cybershield.model;

public record ThreadMetrics(
        long threadId,
        String threadName,
        Thread.State state,
        String role,
        boolean daemon,
        int priority
) {
}
