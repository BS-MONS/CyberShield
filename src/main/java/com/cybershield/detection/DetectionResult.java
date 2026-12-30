package com.cybershield.detection;

public record DetectionResult(
        boolean triggered,
        int riskContribution,
        String threatType,
        String description
) {
    public static DetectionResult none() {
        return new DetectionResult(false, 0, "", "");
    }
}
