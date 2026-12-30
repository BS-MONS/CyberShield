package com.cybershield.model;

public record SystemHealthSnapshot(
        String jvmVersion,
        long uptimeSeconds,
        double cpuLoadPercent,
        long heapUsedMb,
        long heapMaxMb,
        long gcCollectionCount,
        long gcCollectionTimeMs,
        int liveThreadCount,
        int peakThreadCount,
        int deadlockedThreadCount,
        boolean databaseHealthy,
        long databaseSizeKb,
        int queueSize,
        int queueCapacity,
        int droppedEvents,
        int totalErrors,
        String bottleneckHint
) {
}
