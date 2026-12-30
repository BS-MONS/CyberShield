package com.cybershield.model;

public enum ThreatSeverity {
    LOW("Low", 0, 29),
    MEDIUM("Medium", 30, 59),
    HIGH("High", 60, 84),
    CRITICAL("Critical", 85, 100);

    private final String displayName;
    private final int minScore;
    private final int maxScore;

    ThreatSeverity(String displayName, int minScore, int maxScore) {
        this.displayName = displayName;
        this.minScore = minScore;
        this.maxScore = maxScore;
    }

    public String getDisplayName() {
        return displayName;
    }

    public int getMinScore() {
        return minScore;
    }

    public int getMaxScore() {
        return maxScore;
    }

    public static ThreatSeverity fromScore(int riskScore) {
        int clamped = Math.max(0, Math.min(100, riskScore));
        for (ThreatSeverity severity : values()) {
            if (clamped >= severity.minScore && clamped <= severity.maxScore) {
                return severity;
            }
        }
        return LOW;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
