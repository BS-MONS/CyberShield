package com.cybershield.model;

import java.time.Instant;
import java.util.Objects;

public final class BlockedIpEntry {

    private final String ipAddress;
    private final String reason;
    private final Instant blockedAt;
    private final Instant expiresAt;
    private final int riskScore;
    private final boolean autoBlocked;

    public BlockedIpEntry(String ipAddress, String reason, Instant blockedAt, int riskScore, boolean autoBlocked) {
        this(ipAddress, reason, blockedAt, null, riskScore, autoBlocked);
    }

    public BlockedIpEntry(
            String ipAddress,
            String reason,
            Instant blockedAt,
            Instant expiresAt,
            int riskScore,
            boolean autoBlocked) {
        this.ipAddress = Objects.requireNonNull(ipAddress, "ipAddress must not be null");
        this.reason = reason != null ? reason : "Manual block";
        this.blockedAt = blockedAt != null ? blockedAt : Instant.now();
        this.expiresAt = expiresAt;
        this.riskScore = Math.max(0, Math.min(100, riskScore));
        this.autoBlocked = autoBlocked;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public String getReason() {
        return reason;
    }

    public Instant getBlockedAt() {
        return blockedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public boolean isExpired(Instant now) {
        return expiresAt != null && !now.isBefore(expiresAt);
    }

    public int getRiskScore() {
        return riskScore;
    }

    public boolean isAutoBlocked() {
        return autoBlocked;
    }
}
