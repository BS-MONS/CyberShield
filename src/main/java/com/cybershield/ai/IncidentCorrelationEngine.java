package com.cybershield.ai;

import com.cybershield.model.SecurityAlert;
import com.cybershield.util.TimeUtils;

import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class IncidentCorrelationEngine {

    private final ConcurrentHashMap<String, SecurityIncident> activeIncidents = new ConcurrentHashMap<>();
    private final AtomicInteger deduplicatedAlerts = new AtomicInteger(0);

    public SecurityIncident correlate(SecurityAlert alert, String recommendedAction) {
        String key = alert.getSourceIp();
        SecurityIncident incident = activeIncidents.compute(key, (ip, existing) -> {
            String timelineLine = String.format("[%s] %s (Risk %d) - %s",
                    TimeUtils.formatShort(alert.getTimestamp()),
                    alert.getThreatType(),
                    alert.getRiskScore(),
                    alert.getDescription());
            if (existing == null) {
                SecurityIncident created = new SecurityIncident(
                        ip,
                        alert.getThreatType(),
                        alert.getSeverity(),
                        alert.getRiskScore(),
                        recommendedAction
                );
                created.addTimelineEntry(timelineLine, alert.getSeverity(), alert.getRiskScore(), recommendedAction);
                return created;
            }
            deduplicatedAlerts.incrementAndGet();
            existing.addTimelineEntry(timelineLine, alert.getSeverity(), alert.getRiskScore(), recommendedAction);
            return existing;
        });
        return incident;
    }

    public List<SecurityIncident> getPrioritizedIncidents() {
        return activeIncidents.values().stream()
                .sorted(Comparator
                        .comparingInt(SecurityIncident::getMaxRiskScore).reversed()
                        .thenComparing(SecurityIncident::getLastUpdatedAt, Comparator.reverseOrder()))
                .toList();
    }

    public int getDeduplicatedAlertCount() {
        return deduplicatedAlerts.get();
    }

    public void clear() {
        activeIncidents.clear();
        deduplicatedAlerts.set(0);
    }
}
