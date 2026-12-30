package com.cybershield.model;

import java.time.Instant;
import java.util.List;

public record LabBenchmarkReport(
        Instant executedAt,
        int eventCount,
        List<BenchmarkEntry> entries
) {
    public record BenchmarkEntry(
            String strategyName,
            double executionTimeMs,
            double throughputEventsPerSec,
            double memoryDeltaMb,
            double improvementPercentVsBaseline,
            long matchedCount
    ) {
    }
}
