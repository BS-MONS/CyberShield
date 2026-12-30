package com.cybershield.model;

import java.time.Instant;

public record BenchmarkResult(
        Instant executedAt,
        int eventCount,
        double sequentialTimeMs,
        double parallelTimeMs,
        double speedupFactor,
        long sequentialSuspiciousCount,
        long parallelSuspiciousCount,
        double totalRiskWeightedScore
) {
}
