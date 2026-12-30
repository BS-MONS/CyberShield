package com.cybershield.model;

import java.time.Instant;

public record TopologyNode(
        String id,
        String label,
        String ipAddress,
        NodeType nodeType,
        int eventCount,
        int maxRiskScore,
        boolean blocked,
        Instant lastSeen
) {
    public enum NodeType {
        WORKSTATION,
        SERVER,
        THREAT_SOURCE
    }
}
