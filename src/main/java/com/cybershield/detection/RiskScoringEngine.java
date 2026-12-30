package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.NetworkEvent;

import java.util.List;

public class RiskScoringEngine {

    private final List<ThreatDetector> detectors;

    public RiskScoringEngine() {
        this.detectors = List.of(
                new FailedAuthDetector(),
                new AbnormalTrafficDetector(),
                new UnusualAccessDetector(),
                new CorrelationDetector()
        );
    }

    public RiskScoringEngine(List<ThreatDetector> detectors) {
        this.detectors = List.copyOf(detectors);
    }

    public DetectionResult assess(NetworkEvent event, IpActivityState ipState, SecurityConfig config) {
        int maxScore = 5;
        boolean anyTriggered = false;
        String primaryThreat = "";
        StringBuilder details = new StringBuilder();

        for (ThreatDetector detector : detectors) {
            DetectionResult result = detector.evaluate(event, ipState, config);
            if (result.riskContribution() > maxScore) {
                maxScore = result.riskContribution();
            }
            if (result.triggered()) {
                if (!anyTriggered) {
                    primaryThreat = result.threatType();
                } else {
                    maxScore = Math.min(100, maxScore + 10);
                    details.append(" | ");
                }
                anyTriggered = true;
                details.append(result.description());
            }
        }

        int finalScore = Math.max(0, Math.min(100, maxScore));
        event.setRiskScore(finalScore);
        event.setSuspicious(anyTriggered || finalScore >= 50);
        ipState.updateMaxRisk(finalScore);

        return new DetectionResult(
                anyTriggered,
                finalScore,
                anyTriggered ? primaryThreat : "Normal Traffic",
                details.toString()
        );
    }
}
