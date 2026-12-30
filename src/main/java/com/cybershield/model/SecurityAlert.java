package com.cybershield.model;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public final class SecurityAlert {

    private final String id;
    private final Instant timestamp;
    private final String sourceIp;
    private final String threatType;
    private final ThreatSeverity severity;
    private final int riskScore;
    private final String description;
    private final int relatedEventCount;
    private volatile boolean acknowledged;
    private volatile boolean blocked;

    public SecurityAlert(
            String id,
            Instant timestamp,
            String sourceIp,
            String threatType,
            ThreatSeverity severity,
            int riskScore,
            String description,
            int relatedEventCount,
            boolean acknowledged,
            boolean blocked) {
        this.id = id != null ? id : UUID.randomUUID().toString();
        this.timestamp = timestamp != null ? timestamp : Instant.now();
        this.sourceIp = Objects.requireNonNull(sourceIp, "sourceIp must not be null");
        this.threatType = Objects.requireNonNull(threatType, "threatType must not be null");
        this.severity = Objects.requireNonNull(severity, "severity must not be null");
        this.riskScore = Math.max(0, Math.min(100, riskScore));
        this.description = description != null ? description : "";
        this.relatedEventCount = Math.max(1, relatedEventCount);
        this.acknowledged = acknowledged;
        this.blocked = blocked;
    }

    public static SecurityAlert create(
            String sourceIp,
            String threatType,
            int riskScore,
            String description,
            int relatedEventCount,
            boolean blocked) {
        return new SecurityAlert(
                UUID.randomUUID().toString(),
                Instant.now(),
                sourceIp,
                threatType,
                ThreatSeverity.fromScore(riskScore),
                riskScore,
                description,
                relatedEventCount,
                false,
                blocked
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

    public String getThreatType() {
        return threatType;
    }

    public ThreatSeverity getSeverity() {
        return severity;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public String getDescription() {
        return description;
    }

    public int getRelatedEventCount() {
        return relatedEventCount;
    }

    public boolean isAcknowledged() {
        return acknowledged;
    }

    public void setAcknowledged(boolean acknowledged) {
        this.acknowledged = acknowledged;
    }

    public boolean isBlocked() {
        return blocked;
    }

    public void setBlocked(boolean blocked) {
        this.blocked = blocked;
    }
}
