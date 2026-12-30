package com.cybershield.model;

import java.util.Map;

public record DashboardSnapshot(
        long totalEvents,
        long suspiciousEvents,
        long detectedThreats,
        int blockedIpCount,
        int activeThreads,
        int queueSize,
        int queueCapacity,
        long completedTasks,
        double eventsPerSecond,
        SimulationState simulationState,
        Map<ThreatSeverity, Long> threatDistribution,
        Map<EventType, Long> eventTypeDistribution
) {
}
