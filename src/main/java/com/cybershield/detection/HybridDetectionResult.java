package com.cybershield.detection;

public record HybridDetectionResult(
        boolean triggered,
        int unifiedRiskScore,
        double ruleScore,
        double statisticalScore,
        double mlScore,
        double confidencePercent,
        String detectionMethod,
        String threatType,
        String supportingEvidence,
        String recommendedResponse
) {
}
