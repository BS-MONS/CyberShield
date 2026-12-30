package com.cybershield.detection;

import com.cybershield.ai.AutomatedResponseEngine;
import com.cybershield.ai.DeviceBehavioralProfile;
import com.cybershield.ai.FeatureExtractor;
import com.cybershield.ai.MachineLearningLabService;
import com.cybershield.config.SecurityConfig;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.ThreatSeverity;

public class HybridDetectionEngine {

    private final RiskScoringEngine ruleEngine;
    private final MachineLearningLabService mlLab;
    private final AutomatedResponseEngine responseEngine;

    public HybridDetectionEngine(
            RiskScoringEngine ruleEngine,
            MachineLearningLabService mlLab,
            AutomatedResponseEngine responseEngine) {
        this.ruleEngine = ruleEngine;
        this.mlLab = mlLab;
        this.responseEngine = responseEngine;
    }

    public HybridDetectionResult evaluate(
            NetworkEvent event,
            IpActivityState ipState,
            DeviceBehavioralProfile profile,
            SecurityConfig config) {

        DetectionResult ruleRes = ruleEngine.assess(event, ipState, config);
        double ruleScore = ruleRes.riskContribution();

        double[] features = FeatureExtractor.extract(event, profile);
        double statScore = mlLab.getStatisticalModel().isTrained()
                ? mlLab.getStatisticalModel().predictAnomalyScore(features)
                : 0.0;

        double lrScore = mlLab.getLogisticModel().isTrained()
                ? mlLab.getLogisticModel().predictAnomalyScore(features)
                : 0.0;
        double nbScore = mlLab.getNaiveBayesModel().isTrained()
                ? mlLab.getNaiveBayesModel().predictAnomalyScore(features)
                : 0.0;
        double mlScore = (lrScore > 0 || nbScore > 0) ? (lrScore * 0.6 + nbScore * 0.4) : 0.0;

double sensitivityMultiplier = (profile != null && profile.isHighSensitivity()) ? 1.15 : 1.0;
        double fused;
        if (mlLab.getLogisticModel().isTrained() && mlLab.getStatisticalModel().isTrained()) {
            fused = Math.max(ruleScore * 0.85, (ruleScore * 0.50) + (statScore * 0.20) + (mlScore * 0.30));
        } else {
            fused = ruleScore;
        }
        int unifiedScore = (int) Math.max(0, Math.min(100, Math.round(fused * sensitivityMultiplier)));

        event.setRiskScore(unifiedScore);
        boolean triggered = ruleRes.triggered() || unifiedScore >= 55;
        event.setSuspicious(triggered || unifiedScore >= 45);
        ipState.updateMaxRisk(unifiedScore);

String method;
        if (ruleRes.triggered() && mlScore >= 55 && statScore >= 50) {
            method = "Hybrid (Rule + Stat + ML)";
        } else if (mlScore >= 60 && !ruleRes.triggered()) {
            method = "ML Anomaly (" + (lrScore >= nbScore ? "LogReg" : "NaiveBayes") + ")";
        } else if (statScore >= 60 && !ruleRes.triggered()) {
            method = "Statistical Z-Score";
        } else {
            method = "Rule-Based + Behavioral";
        }

        double agreement = 0.0;
        if (ruleScore >= 50) agreement += 35.0;
        if (statScore >= 50) agreement += 30.0;
        if (mlScore >= 50) agreement += 35.0;
        double confidence = Math.max(40.0, Math.min(99.0, agreement > 0 ? agreement : 55.0));

        String threatType = ruleRes.triggered()
                ? ruleRes.threatType()
                : (triggered ? "AI-Detected Behavioral Anomaly" : "Normal Traffic");

        String evidence = String.format(
                "Rule=%.0f | StatZ=%.1f | ML=%.1f | Dev=%.2f | %s",
                ruleScore, statScore, mlScore,
                profile != null ? profile.getLastBehavioralDeviation() : 0.0,
                ruleRes.description().isBlank() ? "Anomalous feature vector detected" : ruleRes.description()
        );

        ThreatSeverity sev = ThreatSeverity.fromScore(unifiedScore);
        String recommendation = responseEngine.recommendAction(
                sev, threatType, profile != null && profile.isIsolated());

        return new HybridDetectionResult(
                triggered, unifiedScore, ruleScore, statScore, mlScore,
                confidence, method, threatType, evidence, recommendation
        );
    }
}
