package com.cybershield.model;

public record TopologyEdge(
        String sourceIp,
        String destinationIp,
        EventType lastEventType,
        int riskScore,
        boolean suspicious,
        long bytesTransferred
) {
}
