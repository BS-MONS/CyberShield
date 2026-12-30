package com.cybershield.ai;

import com.cybershield.model.BlockedIpEntry;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SecurityAlert;
import com.cybershield.service.CyberShieldService;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

public class SecurityAssistantService {

    private static final String HEADER = "[Rule-Based Analytical Assistant | Live Telemetry]\n";

    public String answerQuestion(String question, CyberShieldService service) {
        if (question == null || question.isBlank()) {
            return HEADER + "Please enter a security question (e.g., 'Which device presents the highest risk?').";
        }
        String q = question.toLowerCase(Locale.ROOT);

        if (q.contains("block") || q.contains("pourquoi")) {
            return HEADER + explainBlockedIps(q, service);
        }
        if (q.contains("highest risk") || q.contains("device") || q.contains("risque")) {
            return HEADER + findHighestRiskDevice(service);
        }
        if (q.contains("last hour") || q.contains("happened") || q.contains("heure")) {
            return HEADER + summarizeLastHour(service);
        }
        if (q.contains("increas") || q.contains("trend") || q.contains("augment")) {
            return HEADER + analyzeIncreasingThreats(service);
        }
        if (q.contains("recommend") || q.contains("response") || q.contains("action")) {
            return HEADER + summarizeRecommendations(service);
        }
        if (q.contains("efficien") || q.contains("accurac") || q.contains("model") || q.contains("performance")) {
            return HEADER + summarizeModelEfficiency(service);
        }

var snap = service.captureDashboardSnapshot();
        return HEADER + String.format(
                "Current Telemetry: %,d total events processed (%,d suspicious), %,d alerts, %d blocked IPs, %d open incidents.\n"
                        + "Try asking: 'Why was an IP blocked?', 'Which device presents the highest risk?', "
                        + "'What happened during the last hour?', 'Which threats are increasing?', "
                        + "'What is the recommended response?', or 'How efficient is the detection engine?'.",
                snap.totalEvents(), snap.suspiciousEvents(), snap.detectedThreats(),
                snap.blockedIpCount(), service.getPrioritizedIncidents().size()
        );
    }

    private String explainBlockedIps(String q, CyberShieldService service) {
        List<BlockedIpEntry> blocked = service.getBlockedIps();
        if (blocked.isEmpty()) {
            return "No IP addresses are currently blocked in the simulated environment.";
        }
        
        for (BlockedIpEntry entry : blocked) {
            if (q.contains(entry.getIpAddress())) {
                return String.format("IP %s was blocked (%s) with Risk Score %d/100. Reason: %s. Expires: %s.",
                        entry.getIpAddress(),
                        entry.isAutoBlocked() ? "Auto-Blocked" : "Manual",
                        entry.getRiskScore(),
                        entry.getReason(),
                        entry.getExpiresAt() != null ? entry.getExpiresAt().toString() : "Permanent");
            }
        }
        String summary = blocked.stream()
                .limit(5)
                .map(b -> String.format("- %s (Risk %d): %s", b.getIpAddress(), b.getRiskScore(), b.getReason()))
                .collect(Collectors.joining("\n"));
        return "Currently blocked IPs (" + blocked.size() + " total):\n" + summary;
    }

    private String findHighestRiskDevice(CyberShieldService service) {
        return service.getDeviceProfiles().stream()
                .max(Comparator.comparingDouble(DeviceBehavioralProfile::getAverageHistoricalRisk))
                .map(p -> String.format(
                        "Highest-risk device: %s (%s) | Avg Risk: %.1f/100 | Peak Risk: %d | Connections: %d | Auth Failures: %d | Isolated: %s",
                        p.getHostName(), p.getIpAddress(), p.getAverageHistoricalRisk(),
                        p.getPeakRiskScore(), p.getTotalConnections(), p.getAuthFailureCount(), p.isIsolated()))
                .orElse("No device behavioral profiles recorded yet. Start the simulation or run a burst first.");
    }

    private String summarizeLastHour(CyberShieldService service) {
        Instant oneHourAgo = Instant.now().minusSeconds(3600);
        List<NetworkEvent> recent = service.getAllBufferedEvents().stream()
                .filter(e -> !e.getTimestamp().isBefore(oneHourAgo))
                .toList();
        long susp = recent.stream().filter(NetworkEvent::isSuspicious).count();
        long recentAlerts = service.getAlerts().stream()
                .filter(a -> !a.getTimestamp().isBefore(oneHourAgo))
                .count();
        return String.format("Last 60 minutes: %,d events observed (%,d suspicious), %,d security alerts generated, %d active incidents.",
                recent.size(), susp, recentAlerts, service.getPrioritizedIncidents().size());
    }

    private String analyzeIncreasingThreats(CyberShieldService service) {
        List<SecurityAlert> alerts = service.getAlerts();
        if (alerts.isEmpty()) {
            return "No security alerts recorded yet to determine threat trends.";
        }
        Map<String, Long> counts = alerts.stream()
                .limit(200)
                .collect(Collectors.groupingBy(SecurityAlert::getThreatType, Collectors.counting()));
        String top = counts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder()))
                .limit(4)
                .map(e -> String.format("- %s: %d recent alerts", e.getKey(), e.getValue()))
                .collect(Collectors.joining("\n"));
        return "Most active / increasing threat categories:\n" + top;
    }

    private String summarizeRecommendations(CyberShieldService service) {
        List<SecurityIncident> incidents = service.getPrioritizedIncidents();
        if (incidents.isEmpty()) {
            return "No open security incidents. Continue standard monitoring.";
        }
        return incidents.stream()
                .limit(3)
                .map(inc -> String.format("[%s] %s (%s, Risk %d): %s",
                        inc.getSeverity(), inc.getId(), inc.getSourceIp(), inc.getMaxRiskScore(), inc.getRecommendedAction()))
                .collect(Collectors.joining("\n"));
    }

    private String summarizeModelEfficiency(CyberShieldService service) {
        List<ModelEvaluationResult> evals = service.getMlLabService().getLastEvaluations();
        var sys = service.captureSystemMetrics();
        if (evals.isEmpty()) {
            return String.format("ML models have not been evaluated in the ML Lab yet. Avg processing latency is %.1f us.",
                    sys.avgProcessingLatencyMicros());
        }
        String metrics = evals.stream()
                .map(r -> String.format("- %s: Accuracy=%.1f%%, Precision=%.1f%%, Recall=%.1f%%, F1=%.1f%% (FP=%d, FN=%d)",
                        r.modelName(), r.accuracy() * 100, r.precision() * 100, r.recall() * 100, r.f1Score() * 100,
                        r.falsePositiveRate() > 0 ? r.falsePositives() : 0, r.falseNegatives()))
                .collect(Collectors.joining("\n"));
        return String.format("Engine Efficiency (Avg Latency: %.1f us):\n%s",
                sys.avgProcessingLatencyMicros(), metrics);
    }
}
