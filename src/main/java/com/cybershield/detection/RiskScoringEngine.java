package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.NetworkEvent;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Aggregates ThreatDetector strategies into a unified risk score (0–100).
 * Applies course concepts:
 * - JAVA- Chap1.pdf: Strategy / OCP / DIP (depends on ThreatDetector abstraction)
 * - JAVA- Chap1_List.pdf: ArrayList<ThreatDetector> dynamic rule registry
 * - JAVA- Lambda.pdf: lambda expressions stored in ArrayList<ThreatDetector> and executed in a loop
 */
public class RiskScoringEngine {

    private final ArrayList<ThreatDetector> detectors;

    public RiskScoringEngine() {
        this.detectors = new ArrayList<>(List.of(
                new FailedAuthDetector(),
                new AbnormalTrafficDetector(),
                new UnusualAccessDetector(),
                new CorrelationDetector()
        ));
    }

    public RiskScoringEngine(List<ThreatDetector> detectors) {
        this.detectors = new ArrayList<>(detectors);
    }

    /**
     * Factory showcasing @FunctionalInterface lambdas stored in an ArrayList
     * (single-expression and block lambdas — course: JAVA- Lambda.pdf p.18-25).
     */
    public static RiskScoringEngine createDefaultWithLambdas() {
        RiskScoringEngine engine = new RiskScoringEngine();

        // Single-expression lambda ThreatDetector
        ThreatDetector sensitivePortRule = (event, ipState, config) ->
                (event.getPort() == 4444 || event.getPort() == 31337)
                        ? new DetectionResult(true, 85, "Backdoor Port", "Suspicious C2 port " + event.getPort())
                        : DetectionResult.none();

        // Block lambda ThreatDetector (multi-line with conditional return)
        ThreatDetector exfiltrationSpikeRule = (event, ipState, config) -> {
            if (event.getBytesTransferred() > 5_000_000L && event.isSuspicious()) {
                return new DetectionResult(true, 90, "Data Exfiltration",
                        "Large outbound spike: " + event.getBytesTransferred() + " bytes");
            }
            return DetectionResult.none();
        };

        engine.addDetector(sensitivePortRule);
        engine.addDetector(exfiltrationSpikeRule);
        return engine;
    }

    public void addDetector(ThreatDetector detector) {
        if (detector != null) {
            detectors.add(detector);
        }
    }

    public List<ThreatDetector> getDetectors() {
        return Collections.unmodifiableList(detectors);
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
