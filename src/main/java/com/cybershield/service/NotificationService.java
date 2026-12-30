package com.cybershield.service;

import com.cybershield.model.NotificationItem;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.ThreatSeverity;

import java.awt.Toolkit;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

public class NotificationService {

    private static final int DUPLICATE_COOLDOWN_SECONDS = 8;

    private final List<NotificationItem> history = new ArrayList<>();
    private final ConcurrentHashMap<String, Instant> lastAlertByKey = new ConcurrentHashMap<>();
    private volatile boolean soundEnabled = false;
    private volatile ThreatSeverity minimumSeverity = ThreatSeverity.MEDIUM;

    public synchronized NotificationItem publishFromAlert(SecurityAlert alert) {
        if (alert.getSeverity().ordinal() < minimumSeverity.ordinal()) {
            return null;
        }
        String key = alert.getSourceIp() + "|" + alert.getThreatType();
        Instant now = Instant.now();
        Instant last = lastAlertByKey.get(key);
        if (last != null && now.isBefore(last.plusSeconds(DUPLICATE_COOLDOWN_SECONDS))) {
            return null; 
        }
        lastAlertByKey.put(key, now);

        NotificationItem item = new NotificationItem(
                alert.getSourceIp(),
                "[" + alert.getSeverity() + "] " + alert.getThreatType(),
                "Source: " + alert.getSourceIp() + " | Risk: " + alert.getRiskScore() + "/100",
                alert.getSeverity()
        );
        history.add(0, item);
        if (history.size() > 300) {
            history.remove(history.size() - 1);
        }

        if (soundEnabled && (alert.getSeverity() == ThreatSeverity.HIGH || alert.getSeverity() == ThreatSeverity.CRITICAL)) {
            try {
                Toolkit.getDefaultToolkit().beep();
            } catch (Exception ignored) {
                
            }
        }
        return item;
    }

    public synchronized List<NotificationItem> getHistorySnapshot() {
        return new ArrayList<>(history);
    }

    public synchronized long getUnreadCount() {
        return history.stream().filter(n -> !n.isRead()).count();
    }

    public synchronized void markAllRead() {
        for (NotificationItem item : history) {
            item.setRead(true);
        }
    }

    public synchronized void clear() {
        history.clear();
        lastAlertByKey.clear();
    }

    public boolean isSoundEnabled() { return soundEnabled; }
    public void setSoundEnabled(boolean soundEnabled) { this.soundEnabled = soundEnabled; }
    public ThreatSeverity getMinimumSeverity() { return minimumSeverity; }
    public void setMinimumSeverity(ThreatSeverity minimumSeverity) {
        if (minimumSeverity != null) this.minimumSeverity = minimumSeverity;
    }
}
