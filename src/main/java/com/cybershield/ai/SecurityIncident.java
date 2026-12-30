package com.cybershield.ai;

import com.cybershield.model.ThreatSeverity;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

public class SecurityIncident {

    private final String id;
    private final String sourceIp;
    private final Instant createdAt;
    private volatile Instant lastUpdatedAt;
    private volatile ThreatSeverity severity;
    private volatile int maxRiskScore;
    private volatile int alertCount;
    private volatile String title;
    private volatile String recommendedAction;
    private volatile String status;
    private volatile String priority;
    private final List<String> timeline = new ArrayList<>();
    private final List<String> investigationNotes = new ArrayList<>();

    public SecurityIncident(String sourceIp, String title, ThreatSeverity severity, int riskScore, String recommendedAction) {
        this.id = "INC-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        this.sourceIp = sourceIp;
        this.createdAt = Instant.now();
        this.lastUpdatedAt = this.createdAt;
        this.title = title;
        this.severity = severity;
        this.maxRiskScore = riskScore;
        this.alertCount = 1;
        this.recommendedAction = recommendedAction;
        this.status = "OPEN";
        this.priority = switch (severity) {
            case CRITICAL -> "P1-CRITICAL";
            case HIGH -> "P2-HIGH";
            case MEDIUM -> "P3-MEDIUM";
            case LOW -> "P4-LOW";
        };
    }

    public synchronized void addTimelineEntry(String entry, ThreatSeverity newSeverity, int riskScore, String recommendation) {
        this.lastUpdatedAt = Instant.now();
        this.alertCount++;
        if (riskScore > this.maxRiskScore) {
            this.maxRiskScore = riskScore;
            this.severity = newSeverity;
        }
        if (recommendation != null && !recommendation.isBlank()) {
            this.recommendedAction = recommendation;
        }
        if (timeline.size() < 25) {
            timeline.add(entry);
        }
    }

    public String getId() { return id; }
    public String getSourceIp() { return sourceIp; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastUpdatedAt() { return lastUpdatedAt; }
    public ThreatSeverity getSeverity() { return severity; }
    public int getMaxRiskScore() { return maxRiskScore; }
    public int getAlertCount() { return alertCount; }
    public String getTitle() { return title; }
    public String getRecommendedAction() { return recommendedAction; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getPriority() { return priority; }
    public void setPriority(String priority) { this.priority = priority; }

    public synchronized void addInvestigationNote(String note) {
        if (note != null && !note.isBlank()) {
            investigationNotes.add("[" + Instant.now().toString().substring(11, 19) + "] " + note.trim());
        }
    }

    public synchronized List<String> getInvestigationNotesSnapshot() {
        return Collections.unmodifiableList(new ArrayList<>(investigationNotes));
    }

    public synchronized List<String> getTimelineSnapshot() {
        return Collections.unmodifiableList(new ArrayList<>(timeline));
    }
}
