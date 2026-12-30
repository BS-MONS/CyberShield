package com.cybershield.model;

import java.time.Instant;
import java.util.UUID;

public final class NotificationItem {

    private final String id;
    private final Instant timestamp;
    private final String sourceIp;
    private final String title;
    private final String message;
    private final ThreatSeverity severity;
    private volatile boolean read;

    public NotificationItem(String sourceIp, String title, String message, ThreatSeverity severity) {
        this.id = UUID.randomUUID().toString();
        this.timestamp = Instant.now();
        this.sourceIp = sourceIp;
        this.title = title;
        this.message = message;
        this.severity = severity;
        this.read = false;
    }

    public String getId() { return id; }
    public Instant getTimestamp() { return timestamp; }
    public String getSourceIp() { return sourceIp; }
    public String getTitle() { return title; }
    public String getMessage() { return message; }
    public ThreatSeverity getSeverity() { return severity; }
    public boolean isRead() { return read; }
    public void setRead(boolean read) { this.read = read; }
}
