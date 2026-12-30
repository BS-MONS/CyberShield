package com.cybershield.model;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

public final class NetworkEvent {

    private final String id;
    private final Instant timestamp;
    private final String sourceIp;
    private final String destinationIp;
    private final String sourceHost;
    private final int port;
    private final EventType eventType;
    private final long bytesTransferred;
    private final List<String> payloadTags;
    private final String details;
    private volatile int riskScore;
    private volatile boolean suspicious;

    public NetworkEvent(
            String id,
            Instant timestamp,
            String sourceIp,
            String destinationIp,
            String sourceHost,
            int port,
            EventType eventType,
            long bytesTransferred,
            List<String> payloadTags,
            String details,
            int riskScore,
            boolean suspicious) {
        this.id = id != null ? id : UUID.randomUUID().toString();
        this.timestamp = timestamp != null ? timestamp : Instant.now();
        this.sourceIp = Objects.requireNonNull(sourceIp, "sourceIp must not be null");
        this.destinationIp = Objects.requireNonNull(destinationIp, "destinationIp must not be null");
        this.sourceHost = sourceHost != null ? sourceHost : "unknown-host";
        this.port = port;
        this.eventType = Objects.requireNonNull(eventType, "eventType must not be null");
        this.bytesTransferred = Math.max(0L, bytesTransferred);
        this.payloadTags = payloadTags != null ? List.copyOf(payloadTags) : List.of();
        this.details = details != null ? details : "";
        this.riskScore = Math.max(0, Math.min(100, riskScore));
        this.suspicious = suspicious;
    }

    public static NetworkEvent create(
            String sourceIp,
            String destinationIp,
            String sourceHost,
            int port,
            EventType eventType,
            long bytesTransferred,
            List<String> payloadTags,
            String details) {
        return new NetworkEvent(
                UUID.randomUUID().toString(),
                Instant.now(),
                sourceIp,
                destinationIp,
                sourceHost,
                port,
                eventType,
                bytesTransferred,
                payloadTags,
                details,
                0,
                false
        );
    }

    public String getId() {
        return id;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getDestinationIp() {
        return destinationIp;
    }

    public String getSourceHost() {
        return sourceHost;
    }

    public int getPort() {
        return port;
    }

    public EventType getEventType() {
        return eventType;
    }

    public long getBytesTransferred() {
        return bytesTransferred;
    }

    public List<String> getPayloadTags() {
        return payloadTags;
    }

    public String getDetails() {
        return details;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(int riskScore) {
        this.riskScore = Math.max(0, Math.min(100, riskScore));
    }

    public boolean isSuspicious() {
        return suspicious;
    }

    public void setSuspicious(boolean suspicious) {
        this.suspicious = suspicious;
    }

    public ThreatSeverity getSeverity() {
        return ThreatSeverity.fromScore(riskScore);
    }
}
