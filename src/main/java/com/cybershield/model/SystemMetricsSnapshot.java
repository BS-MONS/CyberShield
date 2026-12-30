package com.cybershield.model;

public record SystemMetricsSnapshot(
        double cpuLoadPercent,
        long heapUsedMb,
        long heapMaxMb,
        double avgProcessingLatencyMicros,
        double maxProcessingLatencyMicros
) {
}
